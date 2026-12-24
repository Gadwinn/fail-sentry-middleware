# FailSentryMiddleware

`FailSentryMiddleware` is a PSR-15 middleware that detects suspicious HTTP outcomes and temporarily blocks abusive IP addresses, inspired by fail2ban-like behavior.

## Features

- PSR-15 compliant middleware (`MiddlewareInterface`)
- Pluggable storage backend via `StorageInterface`
- Built-in file storage implementation with file locking (`FileStorage`)
- Temporary blocks with TTL (`blockTtl`)
- Failure window with TTL (`failureTtl`)
- Configurable suspicious status codes and custom failure detector callback
- Trusted proxy support with secure client IP resolution
- Whitelist support for static IPs and CIDR ranges
- Configurable storage error policy (`fail-open` or `fail-closed`)

## Requirements

- PHP >= 8.3
- A PSR-17 response factory (any implementation)

## Installation

```bash
composer require gadwinn/fail-sentry-middleware
```

## Quick Start

> **Behind a reverse proxy** (nginx, Traefik, Docker, a CDN...), declare it in `trustedProxies` or use `ipAttribute`. Otherwise every visitor has the address of the proxy: one attacker gets the whole site blocked.

```php
<?php

declare(strict_types=1);

use G\FailSentryMiddleware\FailSentryMiddleware;
use G\FailSentryMiddleware\Storage\FileStorage;
$storage = new FileStorage(__DIR__ . '/var/fail-sentry');
$responseFactory = /* any PSR-17 ResponseFactoryInterface */;

$middleware = new FailSentryMiddleware(
	storage: $storage,
	responseFactory: $responseFactory,
	maxAttempts: 5,
	blockTtl: 3600,
	failureTtl: 900,
	failureCodes: [400, 401, 403, 405, 422, 429],
	whitelistedIps: ['127.0.0.1', '10.0.0.0/8'],
	trustedProxies: ['192.168.1.10', '172.16.0.0/12'],
	failOpenOnStorageError: true,
	resetOnSuccess: false,
	ipAttribute: null,
	ipv6Prefix: 64,
	onStorageError: static fn (Throwable $e) => $logger->error($e->getMessage()),
);
```

### Client IP resolved upstream

When the client IP is already resolved by a middleware placed before this one, such as
[`gadwinn/trusted-proxy-middleware`](https://github.com/Gadwinn/trusted-proxy-middleware),
pass the name of its request attribute. A valid IP found there replaces the internal
resolution; without it (attribute missing or invalid), `REMOTE_ADDR` and `trustedProxies`
are used as usual.

```php
$pipeline = [
	new TrustedProxyMiddleware(['172.18.0.5']),              // sets the 'client_ip' attribute
	new FailSentryMiddleware($storage, $responseFactory, ipAttribute: 'client_ip'),
	// ...
];
```

## Stacking Multiple Sentries

You can stack several `FailSentryMiddleware` instances in your PSR-15 pipeline to enforce independent policies per status code. Each instance must use its own storage directory so that failure counters remain isolated.

```php
<?php

declare(strict_types=1);

use G\FailSentryMiddleware\FailSentryMiddleware;
use G\FailSentryMiddleware\Storage\FileStorage;
$responseFactory = /* any PSR-17 ResponseFactoryInterface */;

// Aggressive rate-limit abuse: block after 5 × 429 within 15 minutes
$sentryRateLimit = new FailSentryMiddleware(
	storage: new FileStorage(__DIR__ . '/var/fail-sentry-429'),
	responseFactory: $responseFactory,
	maxAttempts: 5,
	blockTtl: 3600,
	failureTtl: 900,
	failureCodes: [429],
);

// Scanning/enumeration: block after 20 × 404 within 15 minutes
$sentryScanner = new FailSentryMiddleware(
	storage: new FileStorage(__DIR__ . '/var/fail-sentry-404'),
	responseFactory: $responseFactory,
	maxAttempts: 20,
	blockTtl: 3600,
	failureTtl: 900,
	failureCodes: [404],
);

// Broad catch-all: block after 50 auth/validation failures within 1 hour
$sentryCatchAll = new FailSentryMiddleware(
	storage: new FileStorage(__DIR__ . '/var/fail-sentry-auth'),
	responseFactory: $responseFactory,
	maxAttempts: 50,
	blockTtl: 86400,
	failureTtl: 3600,
	failureCodes: [401, 403, 422],
);

// Add all three to your middleware pipeline (the one counting 429 comes last)
$app->pipe($sentryScanner);
$app->pipe($sentryCatchAll);
$app->pipe($sentryRateLimit);
```

> Each sentry tracks failures independently. An IP blocked by one sentry is not automatically blocked by the others. A sentry placed before another one sees the `429` of its blocks: only the innermost sentry should count `429`, or a short block would turn into a long one.

## How Failure Detection Works

By default, a request is considered suspicious when the response status code is in `failureCodes`.

You can override this with a custom detector:

```php
$middleware = new FailSentryMiddleware(
	storage: $storage,
	responseFactory: $responseFactory,
	failureDetector: static fn (\Psr\Http\Message\ResponseInterface $response): bool =>
		$response->getStatusCode() >= 400,
);
```

## Security Notes

- Client IP is resolved from `REMOTE_ADDR` by default, or read from the `ipAttribute` request attribute when configured (the middleware which sets it must be trusted).
- `X-Forwarded-For` is used only when `REMOTE_ADDR` is a trusted proxy. It is read from right to left and an invalid entry stops the reading: what stands on its left may have been written by the client. `X-Real-IP` is never read. A trusted proxy itself is never blocked.
- An invalid address or range in `whitelistedIps` or `trustedProxies` throws an `InvalidArgumentException`.
- IPv6 addresses are counted and blocked by /64 network (`ipv6Prefix`), the smallest block a customer gets.
- Only responses are counted: an exception thrown by the application is not a failure. Place the middleware that turns exceptions into responses *after* this one.
- A storage failure is reported to `onStorageError` (`error_log()` by default); `failOpenOnStorageError` then decides what happens to the request.
- IP addresses are compared and stored in canonical form (`0:0:0:0:0:0:0:1` and `::1` are the same address).
- Failures expire with `failureTtl` only: a valid request slipped between attempts does not clear them. Pass `resetOnSuccess: true` to count *consecutive* failures instead (friendlier, but easier to evade).
- `404` is not a failure by default (a missing favicon or a dead link would block ordinary visitors): add it to `failureCodes` in a dedicated sentry with a high `maxAttempts` to catch scanners, as shown above.
- Blocked responses return `429` with `Retry-After` and `Cache-Control: no-store` headers.

## Storage Backend Contract

Any backend must implement:

- `isBlocked(string $ip): bool`
- `addFailure(string $ip, int $ttl): void`
- `countFailures(string $ip): int`
- `blockIp(string $ip, int $ttl): void`
- `resetFailures(string $ip): void`

`FileStorage` keeps one small file per address in its directory, so that an ordinary visitor only costs a file lookup, whatever the number of addresses under watch. Expired files are removed from time to time (or call `cleanUp()` from a scheduled task). To unblock an address by hand, delete its file (`1.2.3.4.log`, `2001-db8--_64.log`). With several web servers, implement `StorageInterface` on a shared storage (Redis...).

## Development

```bash
composer test-all
```

## License

MIT, see [LICENSE](LICENSE).
