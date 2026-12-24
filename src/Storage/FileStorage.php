<?php

declare(strict_types=1);

namespace G\FailSentryMiddleware\Storage;

use InvalidArgumentException;
use RuntimeException;

/**
 * Keeps one small file per IP address in a directory: a visitor without failure costs a single
 * file lookup, whatever the number of addresses under watch.
 *
 * A file is a journal, one line per event: "F <expiry>" for a failure, "B <expiry>" for a block.
 * Lines are only appended, so an interrupted write never loses the previous ones. The modification
 * time of a file is the date its last event expires: older files are removed by a periodic cleanup.
 */
class FileStorage implements StorageInterface
{
    private const string EXTENSION = '.log';
    private const string FAILURE = 'F';
    private const string BLOCK = 'B';
    private const string REGEX_LINE = '/^([FB]) (\d+)\n/m';
    /** Beyond this size, the expired lines are dropped */
    private const int COMPACT_BYTES = 4096;
    /** One new file out of this number triggers the cleanup of the directory */
    private const int CLEANUP_ODDS = 100;

    /**
     * @param string $directory Directory reserved to this storage, created when missing
     *
     * @throws InvalidArgumentException If the path is an existing file.
     */
    public function __construct(private readonly string $directory)
    {
        if (is_file($directory)) {
            throw new InvalidArgumentException(sprintf('The storage path is a file, not a directory: %s', $directory));
        }
    }

    public function isBlocked(string $ip): bool
    {
        return $this->read($ip)[self::BLOCK] !== [];
    }

    public function addFailure(string $ip, int $ttl): void
    {
        $this->append($ip, self::FAILURE, $ttl);
    }

    public function countFailures(string $ip): int
    {
        return count($this->read($ip)[self::FAILURE]);
    }

    public function blockIp(string $ip, int $ttl): void
    {
        $this->append($ip, self::BLOCK, $ttl);
    }

    public function resetFailures(string $ip): void
    {
        if ($this->read($ip)[self::FAILURE] === []) {
            return;
        }

        $path = $this->path($ip);
        $handle = $this->open($path, 'c+', LOCK_EX);
        try {
            $events = [self::FAILURE => []] + $this->parse($handle, $path);
            $this->rewrite($handle, $path, $events);
        } finally {
            fclose($handle);
        }
        $this->touch($path, $events);
    }

    /**
     * Removes the files whose events have all expired. Called from time to time by the storage
     * itself; may also be called by a scheduled task.
     */
    public function cleanUp(): void
    {
        $now = time();
        clearstatcache();

        foreach (@scandir($this->directory, SCANDIR_SORT_NONE) ?: [] as $file) {
            $path = $this->directory . DIRECTORY_SEPARATOR . $file;
            $handle = str_ends_with($file, self::EXTENSION) && (int) @filemtime($path) <= $now
                ? @fopen($path, 'r')
                : false;
            if ($handle === false) {
                continue;
            }

            // The date is only a hint: the content decides, now that nobody can write to it
            if (flock($handle, LOCK_EX | LOCK_NB) && array_filter($this->parse($handle, $path)) === []) {
                @unlink($path);
            }
            fclose($handle);
        }
    }

    /**
     * @return array{F: list<int>, B: list<int>} Expiry dates of the active events
     */
    private function read(string $ip): array
    {
        $path = $this->path($ip);
        if (!is_file($path)) {
            return [self::FAILURE => [], self::BLOCK => []];
        }

        try {
            $handle = $this->open($path, 'r', LOCK_SH);
        } catch (RuntimeException $e) {
            clearstatcache(true, $path);
            if (is_file($path)) {
                throw $e;
            }

            // Removed by a cleanup in the meantime
            return [self::FAILURE => [], self::BLOCK => []];
        }

        try {
            return $this->parse($handle, $path);
        } finally {
            fclose($handle);
        }
    }

    private function append(string $ip, string $type, int $ttl): void
    {
        if (!is_dir($this->directory) && !@mkdir($this->directory, 0o700, true) && !is_dir($this->directory)) {
            throw new RuntimeException(sprintf('Cannot create storage directory: %s', $this->directory));
        }

        $path = $this->path($ip);
        $isNew = !is_file($path);
        $handle = $this->open($path, 'a+', LOCK_EX);

        try {
            $line = $type . ' ' . (time() + $ttl) . "\n";
            // The line break first, should an interrupted write have left an unfinished line
            $this->write($handle, $path, $isNew ? $line : "\n" . $line);

            $events = $this->parse($handle, $path);
            $stat = fstat($handle);
            if ($stat !== false && $stat['size'] > self::COMPACT_BYTES) {
                $this->rewrite($handle, $path, $events);
            }
        } finally {
            fclose($handle);
        }
        $this->touch($path, $events);
        if ($isNew && random_int(1, self::CLEANUP_ODDS) === 1) {
            $this->cleanUp();
        }
    }

    /**
     * @param resource $handle
     *
     * @return array{F: list<int>, B: list<int>}
     */
    private function parse(mixed $handle, string $path): array
    {
        rewind($handle);
        $content = stream_get_contents($handle);
        if ($content === false) {
            throw new RuntimeException(sprintf('Cannot read storage file: %s', $path));
        }

        $events = [self::FAILURE => [], self::BLOCK => []];
        $now = time();
        preg_match_all(self::REGEX_LINE, $content, $matches, PREG_SET_ORDER);
        foreach ($matches as [, $type, $expiry]) {
            if ((int) $expiry > $now) {
                $events[$type === self::BLOCK ? self::BLOCK : self::FAILURE][] = (int) $expiry;
            }
        }

        return $events;
    }

    /**
     * @param resource                          $handle
     * @param array{F: list<int>, B: list<int>} $events
     */
    private function rewrite(mixed $handle, string $path, array $events): void
    {
        $content = '';
        foreach ($events as $type => $expiries) {
            foreach ($expiries as $expiry) {
                $content .= $type . ' ' . $expiry . "\n";
            }
        }

        rewind($handle);
        ftruncate($handle, 0);
        $this->write($handle, $path, $content);
    }

    /**
     * @param resource $handle
     */
    private function write(mixed $handle, string $path, string $content): void
    {
        // A full disk writes less than asked, without any error
        if (@fwrite($handle, $content) !== strlen($content) || !fflush($handle)) {
            throw new RuntimeException(sprintf('Cannot write storage file: %s', $path));
        }
    }

    /**
     * To be called once the file is closed: closing it changes its date on Windows.
     *
     * @param array{F: list<int>, B: list<int>} $events
     */
    private function touch(string $path, array $events): void
    {
        @touch($path, max([0, ...$events[self::FAILURE], ...$events[self::BLOCK]]));
    }

    /**
     * @param int<0, 7> $lock
     *
     * @return resource
     */
    private function open(string $path, string $mode, int $lock): mixed
    {
        $handle = @fopen($path, $mode);
        if ($handle === false) {
            throw new RuntimeException(sprintf('Cannot open storage file: %s', $path));
        }

        if (!flock($handle, $lock)) {
            fclose($handle);
            throw new RuntimeException(sprintf('Cannot lock storage file: %s', $path));
        }

        clearstatcache(true, $path);
        $stat = fstat($handle);
        if ($lock === LOCK_EX && ($stat === false || @fileinode($path) !== $stat['ino'])) {
            // Removed by a cleanup (and maybe created again) while waiting for the lock
            fclose($handle);

            return $this->open($path, $mode, $lock);
        }

        return $handle;
    }

    /**
     * The file name shows the address ("2001-db8--_64.log"): removing the file unblocks it.
     */
    private function path(string $ip): string
    {
        $name = strtr($ip, ':/', '-_');
        if (preg_match('/^[0-9a-f._-]+$/Di', $name) !== 1) {
            $name = hash('sha256', $ip);
        }

        return $this->directory . DIRECTORY_SEPARATOR . $name . self::EXTENSION;
    }
}
