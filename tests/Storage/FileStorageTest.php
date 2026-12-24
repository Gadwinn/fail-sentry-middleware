<?php

declare(strict_types=1);

namespace G\FailSentryMiddleware\Tests\Storage;

use G\FailSentryMiddleware\Storage\FileStorage;
use PHPUnit\Framework\TestCase;
use RuntimeException;

class FileStorageTest extends TestCase
{
    private string $directory;
    private FileStorage $storage;

    protected function setUp(): void
    {
        // A unique path, not created: FileStorage must create the directory.
        $this->directory = sys_get_temp_dir() . '/fail_sentry_test_' . uniqid('', true);
        $this->storage = new FileStorage($this->directory);
    }

    protected function tearDown(): void
    {
        array_map(unlink(...), glob($this->directory . '/*') ?: []);
        @rmdir($this->directory);
    }

    // -------------------------------------------------------------------------
    // isBlocked
    // -------------------------------------------------------------------------

    public function testIsBlockedReturnsFalseForUnknownIp(): void
    {
        $this->assertFalse($this->storage->isBlocked('1.2.3.4'));
    }

    public function testIsBlockedReturnsTrueAfterBlockIp(): void
    {
        $this->storage->blockIp('1.2.3.4', 3600);

        $this->assertTrue($this->storage->isBlocked('1.2.3.4'));
    }

    public function testIsBlockedReturnsFalseAfterTtlExpired(): void
    {
        // TTL of -1 means the expiry timestamp is in the past.
        $this->storage->blockIp('1.2.3.4', -1);

        $this->assertFalse($this->storage->isBlocked('1.2.3.4'));
    }

    public function testIsBlockedDoesNotAffectOtherIps(): void
    {
        $this->storage->blockIp('1.2.3.4', 3600);

        $this->assertFalse($this->storage->isBlocked('5.6.7.8'));
    }

    public function testExpiredBlockIsRemovedFromStorageOnRead(): void
    {
        $this->storage->blockIp('1.2.3.4', -1);
        $this->storage->isBlocked('1.2.3.4'); // triggers cleanup

        // After cleanup, a fresh block should work normally.
        $this->storage->blockIp('1.2.3.4', 3600);

        $this->assertTrue($this->storage->isBlocked('1.2.3.4'));
    }

    // -------------------------------------------------------------------------
    // addFailure / countFailures
    // -------------------------------------------------------------------------

    public function testCountFailuresReturnsZeroForUnknownIp(): void
    {
        $this->assertSame(0, $this->storage->countFailures('1.2.3.4'));
    }

    public function testAddFailureIncrementsCount(): void
    {
        $this->storage->addFailure('1.2.3.4', 3600);
        $this->storage->addFailure('1.2.3.4', 3600);

        $this->assertSame(2, $this->storage->countFailures('1.2.3.4'));
    }

    public function testCountFailuresIgnoresExpiredEntries(): void
    {
        $this->storage->addFailure('1.2.3.4', 3600); // active
        $this->storage->addFailure('1.2.3.4', -1);   // expired

        $this->assertSame(1, $this->storage->countFailures('1.2.3.4'));
    }

    public function testCountFailuresDoesNotMixDifferentIps(): void
    {
        $this->storage->addFailure('1.2.3.4', 3600);
        $this->storage->addFailure('1.2.3.4', 3600);
        $this->storage->addFailure('5.6.7.8', 3600);

        $this->assertSame(2, $this->storage->countFailures('1.2.3.4'));
        $this->assertSame(1, $this->storage->countFailures('5.6.7.8'));
    }

    // -------------------------------------------------------------------------
    // blockIp
    // -------------------------------------------------------------------------

    public function testBlockIpWithZeroTtlIsNotBlocked(): void
    {
        // time() + 0 == time(), and the check is time() < expiresAt, so 0-TTL expires immediately.
        $this->storage->blockIp('1.2.3.4', 0);

        $this->assertFalse($this->storage->isBlocked('1.2.3.4'));
    }

    // -------------------------------------------------------------------------
    // resetFailures
    // -------------------------------------------------------------------------

    public function testResetFailuresClearsAllFailuresForIp(): void
    {
        $this->storage->addFailure('1.2.3.4', 3600);
        $this->storage->addFailure('1.2.3.4', 3600);
        $this->storage->resetFailures('1.2.3.4');

        $this->assertSame(0, $this->storage->countFailures('1.2.3.4'));
    }

    public function testResetFailuresDoesNotAffectOtherIps(): void
    {
        $this->storage->addFailure('1.2.3.4', 3600);
        $this->storage->addFailure('5.6.7.8', 3600);
        $this->storage->resetFailures('1.2.3.4');

        $this->assertSame(0, $this->storage->countFailures('1.2.3.4'));
        $this->assertSame(1, $this->storage->countFailures('5.6.7.8'));
    }

    public function testResetFailuresOnUnknownIpDoesNotThrow(): void
    {
        $this->storage->resetFailures('9.9.9.9'); // should not throw

        $this->assertSame(0, $this->storage->countFailures('9.9.9.9'));
    }

    // -------------------------------------------------------------------------
    // File / directory handling
    // -------------------------------------------------------------------------

    public function testCreatesOneFilePerAddress(): void
    {
        $this->assertDirectoryDoesNotExist($this->directory);

        $this->storage->blockIp('1.2.3.4', 3600);
        $this->storage->addFailure('2001:db8::/64', 3600);

        $this->assertFileExists($this->directory . '/1.2.3.4.log');
        $this->assertFileExists($this->directory . '/2001-db8--_64.log');
    }

    public function testReadsCreateNothing(): void
    {
        $this->storage->isBlocked('1.2.3.4');
        $this->storage->countFailures('1.2.3.4');
        $this->storage->resetFailures('1.2.3.4');

        $this->assertDirectoryDoesNotExist($this->directory);
    }

    public function testKeyCannotEscapeTheDirectory(): void
    {
        $this->storage->blockIp('../../evil', 3600);

        $this->assertTrue($this->storage->isBlocked('../../evil'));
        $this->assertCount(1, glob($this->directory . '/*.log') ?: []);
    }

    public function testThrowsWhenTheDirectoryCannotBeCreated(): void
    {
        $this->storage->blockIp('1.2.3.4', 3600);
        $storage = new FileStorage($this->directory . '/1.2.3.4.log/sub');

        $this->expectException(RuntimeException::class);

        $storage->blockIp('1.2.3.4', 3600);
    }

    public function testExistingFileIsRejected(): void
    {
        $this->expectException(\InvalidArgumentException::class);

        new FileStorage(__FILE__);
    }

    // -------------------------------------------------------------------------
    // Robustness
    // -------------------------------------------------------------------------

    public function testInterruptedWriteLosesNothing(): void
    {
        $this->storage->blockIp('1.2.3.4', 3600);
        $this->storage->addFailure('1.2.3.4', 3600);
        file_put_contents($this->directory . '/1.2.3.4.log', 'F 99', FILE_APPEND);

        $this->storage->addFailure('1.2.3.4', 3600);

        $this->assertTrue($this->storage->isBlocked('1.2.3.4'));
        $this->assertSame(2, $this->storage->countFailures('1.2.3.4'));
    }

    public function testResetFailuresKeepsTheBlock(): void
    {
        $this->storage->addFailure('1.2.3.4', 3600);
        $this->storage->blockIp('1.2.3.4', 3600);
        $this->storage->resetFailures('1.2.3.4');

        $this->assertTrue($this->storage->isBlocked('1.2.3.4'));
        $this->assertSame(0, $this->storage->countFailures('1.2.3.4'));
    }

    public function testLongJournalIsCompacted(): void
    {
        for ($i = 0; $i < 400; $i++) {
            $this->storage->addFailure('1.2.3.4', -1);
        }
        $this->storage->addFailure('1.2.3.4', 3600);

        $this->assertLessThan(5000, filesize($this->directory . '/1.2.3.4.log'));
        $this->assertSame(1, $this->storage->countFailures('1.2.3.4'));
    }

    public function testCleanUpRemovesOnlyExpiredFiles(): void
    {
        $this->storage->addFailure('1.1.1.1', -1);
        $this->storage->blockIp('2.2.2.2', 3600);
        $this->storage->addFailure('2.2.2.2', -1);

        $this->storage->cleanUp();

        $this->assertFileDoesNotExist($this->directory . '/1.1.1.1.log');
        $this->assertTrue($this->storage->isBlocked('2.2.2.2'));
    }

    public function testABlockSurvivesTheCleanUp(): void
    {
        $this->storage->addFailure('1.2.3.4', 3600);
        $this->storage->blockIp('1.2.3.4', 3600);
        $this->storage->resetFailures('1.2.3.4');
        clearstatcache();
        $path = $this->directory . '/1.2.3.4.log';
        $this->assertGreaterThan(time() + 3000, filemtime($path));

        // Whatever the date of the file, copied or restored for instance
        touch($path, time() - 10);
        $this->storage->cleanUp();

        $this->assertTrue($this->storage->isBlocked('1.2.3.4'));
    }

    public function testDirectoryNameMayContainBrackets(): void
    {
        $directory = $this->directory . '[1]';
        $storage = new FileStorage($directory);
        $storage->addFailure('1.2.3.4', -1);
        $storage->cleanUp();

        $this->assertSame(['.', '..'], scandir($directory));
        rmdir($directory);
    }

    public function testResetWithoutFailureLeavesTheFileUntouched(): void
    {
        $this->storage->blockIp('1.2.3.4', 3600);
        $path = $this->directory . '/1.2.3.4.log';
        touch($path, 1000);
        $this->storage->resetFailures('1.2.3.4');
        clearstatcache();

        $this->assertSame(1000, filemtime($path));
    }
}
