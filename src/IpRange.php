<?php

declare(strict_types=1);

namespace G\FailSentryMiddleware;

use InvalidArgumentException;

/**
 * An IP address or a CIDR range. IPv4-mapped IPv6 addresses ("::ffff:1.2.3.4") are handled as IPv4.
 *
 * @internal
 */
final class IpRange
{
    private const int BITS_PER_BYTE = 8;
    private const int BYTE_MASK = 0xFF;
    private const string MAPPED_PREFIX = "\0\0\0\0\0\0\0\0\0\0\xFF\xFF";

    private function __construct(private readonly string $network, private readonly int $prefix)
    {
    }

    /**
     * @throws InvalidArgumentException On an invalid address or prefix length.
     */
    public static function parse(string $range): self
    {
        $parts = explode('/', trim($range), 2);
        $address = $parts[0];
        $length = $parts[1] ?? null;
        $network = self::toBinary($address);
        if ($network === null || ($length !== null && !ctype_digit($length))) {
            throw new InvalidArgumentException("Invalid IP address or CIDR range '$range'.");
        }

        $bits = strlen($network) * self::BITS_PER_BYTE;
        $prefix = $length === null ? $bits : (int) $length;
        if ($length !== null && str_contains($address, ':') && strlen($network) < strlen(self::MAPPED_PREFIX)) {
            // "::ffff:10.0.0.0/104" is the IPv4 range 10.0.0.0/8
            $prefix -= strlen(self::MAPPED_PREFIX) * self::BITS_PER_BYTE;
        }
        if ($prefix < 0 || $prefix > $bits) {
            throw new InvalidArgumentException("Invalid prefix length in CIDR range '$range'.");
        }

        return new self(self::mask($network, $prefix), $prefix);
    }

    /**
     * Canonical form of an address, or null when it is not a valid one.
     */
    public static function normalize(string $ip): ?string
    {
        $binary = self::toBinary(trim($ip));

        return $binary === null ? null : (inet_ntop($binary) ?: null);
    }

    /**
     * Canonical form of the network an IPv6 address belongs to; an IPv4 address is returned as is.
     */
    public static function groupIpv6(string $ip, int $prefix): string
    {
        $binary = self::toBinary($ip);
        if ($binary === null || !str_contains($ip, ':') || $prefix >= strlen($binary) * self::BITS_PER_BYTE) {
            return $ip;
        }

        return inet_ntop(self::mask($binary, $prefix)) . '/' . $prefix;
    }

    public function contains(string $ip): bool
    {
        $binary = self::toBinary($ip);

        return $binary !== null
            && strlen($binary) === strlen($this->network)
            && self::mask($binary, $this->prefix) === $this->network;
    }

    private static function toBinary(string $ip): ?string
    {
        if (filter_var($ip, FILTER_VALIDATE_IP) === false) {
            return null;
        }

        $binary = inet_pton($ip);
        if ($binary === false) {
            return null;
        }

        return str_starts_with($binary, self::MAPPED_PREFIX)
            ? substr($binary, strlen(self::MAPPED_PREFIX))
            : $binary;
    }

    /**
     * Sets to zero every bit after the prefix.
     */
    private static function mask(string $binary, int $prefix): string
    {
        $bytes = intdiv($prefix, self::BITS_PER_BYTE);
        $bits = $prefix % self::BITS_PER_BYTE;
        $masked = substr($binary, 0, $bytes);

        if ($bits > 0) {
            $masked .= chr(ord($binary[$bytes]) & (self::BYTE_MASK << (self::BITS_PER_BYTE - $bits)) & self::BYTE_MASK);
        }

        return str_pad($masked, strlen($binary), "\0");
    }
}
