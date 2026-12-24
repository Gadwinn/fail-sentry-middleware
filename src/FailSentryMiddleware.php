<?php

declare(strict_types=1);

namespace G\FailSentryMiddleware;

use G\FailSentryMiddleware\Storage\StorageInterface;
use InvalidArgumentException;
use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\MiddlewareInterface;
use Psr\Http\Server\RequestHandlerInterface;
use Throwable;

class FailSentryMiddleware implements MiddlewareInterface
{
    private const int MIN_STATUS_CODE = 100;
    private const int MAX_STATUS_CODE = 599;
    private const int IPV6_BITS = 128;
    private const int DEFAULT_IPV6_PREFIX = 64;

    /** @var list<IpRange> */
    private readonly array $whitelist;

    /** @var list<IpRange> */
    private readonly array $proxies;

    /**
     * @param StorageInterface                         $storage
     *   Storage backend for failures and blocks.
     * @param ResponseFactoryInterface                 $responseFactory
     *   PSR-17 factory used to build the 429 response.
     * @param int                                      $maxAttempts
     *   Number of failures before blocking (default: 5).
     * @param int                                      $blockTtl
     *   Block duration in seconds (default: 3600).
     * @param int                                      $failureTtl
     *   Failure window in seconds (default: 3600).
     * @param int[]                                    $failureCodes
     *   HTTP status codes considered suspicious.
     * @param (\Closure(ResponseInterface): bool)|null $failureDetector
     *   Custom detector; overrides $failureCodes when set.
     * @param string[]                                 $whitelistedIps
     *   IP addresses or CIDR ranges never blocked.
     * @param string[]                                 $trustedProxies
     *   Trusted proxy IPs or CIDR ranges for header resolution. Mandatory behind a reverse proxy
     *   (or $ipAttribute): otherwise every visitor shares the address of the proxy, and one
     *   attacker gets everybody blocked. A trusted proxy itself is never blocked.
     * @param bool                                     $failOpenOnStorageError
     *   When true (default): pass through on unresolvable IP or storage error.
     *   When false: block on any uncertainty (unresolvable IP or storage error).
     * @param bool                                     $resetOnSuccess
     *   When true: a non-failure response clears the failures of the IP, so only consecutive
     *   failures lead to a block. When false (default): failures only expire with $failureTtl,
     *   so valid requests slipped between attempts do not help an attacker.
     * @param string|null                              $ipAttribute
     *   Name of a request attribute holding the client IP already resolved upstream (e.g.
     *   'client_ip' set by gadwinn/trusted-proxy-middleware). When the request carries a valid IP
     *   in that attribute, it replaces the internal resolution (REMOTE_ADDR and trusted proxies).
     * @param int                                      $ipv6Prefix
     *   Length of the IPv6 network counted and blocked as a whole (default: 64). A single
     *   customer owns a whole /64: counting its addresses one by one would never block anyone.
     * @param (\Closure(Throwable): void)|null         $onStorageError
     *   Called when the storage fails, the sentry being then blind. Default: PHP's error_log().
     *
     * @throws InvalidArgumentException On an invalid number, status code, IP address or CIDR range.
     */
    public function __construct(
        private readonly StorageInterface $storage,
        private readonly ResponseFactoryInterface $responseFactory,
        private readonly int $maxAttempts = 5,
        private readonly int $blockTtl = 3600,
        private readonly int $failureTtl = 3600,
        private readonly array $failureCodes = [400, 401, 403, 405, 422, 429],
        private readonly \Closure|null $failureDetector = null,
        array $whitelistedIps = [],
        array $trustedProxies = [],
        private readonly bool $failOpenOnStorageError = true,
        private readonly bool $resetOnSuccess = false,
        private readonly ?string $ipAttribute = null,
        private readonly int $ipv6Prefix = self::DEFAULT_IPV6_PREFIX,
        private readonly ?\Closure $onStorageError = null,
    ) {
        $this->whitelist = array_map(IpRange::parse(...), array_values($whitelistedIps));
        $this->proxies = array_map(IpRange::parse(...), array_values($trustedProxies));

        if ($this->ipv6Prefix < 1 || $this->ipv6Prefix > self::IPV6_BITS) {
            throw new InvalidArgumentException('ipv6Prefix must be between 1 and 128.');
        }

        if ($this->maxAttempts < 1) {
            throw new InvalidArgumentException('maxAttempts must be greater than 0.');
        }

        if ($this->blockTtl < 1) {
            throw new InvalidArgumentException('blockTtl must be greater than 0.');
        }

        if ($this->failureTtl < 1) {
            throw new InvalidArgumentException('failureTtl must be greater than 0.');
        }

        foreach ($this->failureCodes as $statusCode) {
            if ($statusCode < self::MIN_STATUS_CODE || $statusCode > self::MAX_STATUS_CODE) {
                throw new InvalidArgumentException('failureCodes must only contain valid HTTP status codes.');
            }
        }
    }

    public function process(ServerRequestInterface $request, RequestHandlerInterface $handler): ResponseInterface
    {
        $ip = $this->resolveIp($request);

        if ($ip === null) {
            // REMOTE_ADDR is server-set and cannot be forged directly by a client.
            // A null result indicates a severely misconfigured server or a proxy
            // chain where every candidate IP is invalid. Respect the configured
            // fail-open/fail-closed policy instead of always passing through.
            return $this->failOpenOnStorageError
                ? $handler->handle($request)
                : $this->createBlockedResponse();
        }

        if ($this->matchesAny($ip, $this->whitelist) || $this->matchesAny($ip, $this->proxies)) {
            return $handler->handle($request);
        }

        $ip = IpRange::groupIpv6($ip, $this->ipv6Prefix);
        $isBlocked = $this->safeIsBlocked($ip);

        if ($isBlocked === true) {
            return $this->createBlockedResponse();
        }

        if ($isBlocked === null && !$this->failOpenOnStorageError) {
            return $this->createBlockedResponse();
        }

        $response = $handler->handle($request);

        if ($this->isFailure($response)) {
            $currentFailures = $this->safeRecordFailureAndCount($ip);

            if ($currentFailures === null) {
                return $this->failOpenOnStorageError ? $response : $this->createBlockedResponse();
            }

            if ($currentFailures >= $this->maxAttempts) {
                if ($this->safeBlockIp($ip)) {
                    // Once the block is over, the count starts again from zero
                    $this->safeResetFailures($ip);
                } elseif ($this->failOpenOnStorageError) {
                    return $response;
                }

                return $this->createBlockedResponse();
            }

            return $response;
        }

        if ($this->resetOnSuccess) {
            $this->safeResetFailures($ip);
        }

        return $response;
    }

    /**
     * Resolves the client IP address, reading proxy headers only when the direct
     * connection comes from a trusted proxy, to prevent IP spoofing.
     *
     * A valid IP found in the $ipAttribute request attribute, when configured, wins.
     * Returns null when REMOTE_ADDR is absent or not a valid IP address.
     * Behind a trusted proxy, X-Forwarded-For gives the client; without a usable entry, the
     * last known proxy is returned (it is never blocked).
     */
    private function resolveIp(ServerRequestInterface $request): ?string
    {
        if ($this->ipAttribute !== null) {
            $attribute = $request->getAttribute($this->ipAttribute);
            $resolved = is_string($attribute) ? IpRange::normalize($attribute) : null;

            if ($resolved !== null) {
                return $resolved;
            }
        }

        $remoteAddr = $request->getServerParams()['REMOTE_ADDR'] ?? null;
        $ip = is_string($remoteAddr) ? IpRange::normalize($remoteAddr) : null;

        if ($ip === null || !$this->matchesAny($ip, $this->proxies)) {
            return $ip;
        }

        // From right to left, each proxy vouching for the previous address: the first one which is
        // not a proxy is the client. What stands on the left of an invalid entry was sent by the
        // client, who could write anything there.
        foreach (array_reverse(explode(',', $request->getHeaderLine('X-Forwarded-For'))) as $entry) {
            $candidate = IpRange::normalize($this->stripPort(trim($entry)));
            if ($candidate === null) {
                break;
            }

            $ip = $candidate;
            if (!$this->matchesAny($ip, $this->proxies)) {
                break;
            }
        }

        return $ip;
    }

    /**
     * Removes the port some proxies append to an address ("1.2.3.4:5678", "[::1]:80").
     */
    private function stripPort(string $address): string
    {
        return preg_replace('/^(?:\[([^\]]+)\]|([0-9.]+))(?::\d+)?$/D', '$1$2', $address) ?? $address;
    }

    /**
     * @param list<IpRange> $ranges
     */
    private function matchesAny(string $ip, array $ranges): bool
    {
        foreach ($ranges as $range) {
            if ($range->contains($ip)) {
                return true;
            }
        }

        return false;
    }

    private function isFailure(ResponseInterface $response): bool
    {
        if ($this->failureDetector !== null) {
            return ($this->failureDetector)($response);
        }

        return in_array($response->getStatusCode(), $this->failureCodes, true);
    }

    private function createBlockedResponse(): ResponseInterface
    {
        $response = $this->responseFactory->createResponse(429);

        return $response
            ->withHeader('Retry-After', (string) $this->blockTtl)
            ->withHeader('Cache-Control', 'no-store');
    }

    private function safeIsBlocked(string $ip): ?bool
    {
        try {
            return $this->storage->isBlocked($ip);
        } catch (Throwable $e) {
            $this->reportStorageError($e);

            return null;
        }
    }

    private function safeRecordFailureAndCount(string $ip): ?int
    {
        try {
            $this->storage->addFailure($ip, $this->failureTtl);

            return $this->storage->countFailures($ip);
        } catch (Throwable $e) {
            $this->reportStorageError($e);

            return null;
        }
    }

    private function safeBlockIp(string $ip): bool
    {
        try {
            $this->storage->blockIp($ip, $this->blockTtl);

            return true;
        } catch (Throwable $e) {
            $this->reportStorageError($e);

            return false;
        }
    }

    private function safeResetFailures(string $ip): void
    {
        try {
            $this->storage->resetFailures($ip);
        } catch (Throwable $e) {
            $this->reportStorageError($e);
        }
    }

    private function reportStorageError(Throwable $error): void
    {
        if ($this->onStorageError !== null) {
            ($this->onStorageError)($error);

            return;
        }

        error_log('fail-sentry storage error: ' . $error->getMessage());
    }
}
