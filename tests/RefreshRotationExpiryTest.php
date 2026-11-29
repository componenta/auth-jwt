<?php

declare(strict_types=1);

namespace Componenta\Auth\Jwt\Tests;

use Componenta\Auth\AuthenticationEvidence;
use Componenta\Auth\Jwt\DatabaseRefreshTokenStore;
use Componenta\Auth\Jwt\RefreshToken;
use Componenta\Auth\Jwt\RefreshTokenRotationStatus;
use Componenta\Auth\Jwt\Tests\Support\SqliteDatabaseFixture;
use Componenta\Clock\FrozenClock;
use Componenta\Identity\Uuid;
use Cycle\Database\DatabaseInterface;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Log\AbstractLogger;
use Psr\Log\LoggerAwareInterface;

final class RefreshRotationExpiryTest extends TestCase
{
    /** @return iterable<string, array{string, int, RefreshTokenRotationStatus}> */
    public static function delays(): iterable
    {
        foreach (['family lock', 'token claim', 'commit'] as $boundary) {
            yield $boundary . ' before expiry' => [$boundary, 29, RefreshTokenRotationStatus::Rotated];
            yield $boundary . ' at expiry' => [$boundary, 30, RefreshTokenRotationStatus::Expired];
            yield $boundary . ' after expiry' => [$boundary, 31, RefreshTokenRotationStatus::Expired];
        }
    }

    /** @return iterable<string, array{int, bool}> */
    public static function lookupDelays(): iterable
    {
        yield 'before expiry' => [29, true];
        yield 'at expiry' => [30, false];
        yield 'after expiry' => [31, false];
    }

    #[DataProvider('lookupDelays')]
    public function testLookupDoesNotReturnExpiredContextAfterStorageRead(int $delay, bool $active): void
    {
        if (!extension_loaded('pdo_sqlite')) {
            self::markTestSkipped('pdo_sqlite is required.');
        }
        $database = SqliteDatabaseFixture::create();
        $clock = new FrozenClock(1000, 'UTC');
        $store = new DatabaseRefreshTokenStore($database);
        $initial = new RefreshToken(
            str_repeat('a', 64),
            Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789abc'),
            str_repeat('b', 64),
            new AuthenticationEvidence(['password']),
            1030,
            2000,
        );
        $store->storeInitial($initial);
        $driver = $database->getDriver(DatabaseInterface::WRITE);
        self::assertInstanceOf(LoggerAwareInterface::class, $driver);
        $logger = new class($clock, $delay) extends AbstractLogger {
            public bool $advanced = false;
            public function __construct(private FrozenClock $clock, private int $delay) {}
            public function log($level, string|\Stringable $message, array $context = []): void
            {
                $sql = (string) $message;
                if (!$this->advanced && str_starts_with($sql, 'SELECT') && str_contains($sql, 'auth_refresh_token_families')) {
                    $this->advanced = true;
                    $this->clock->advance(sprintf('+%d seconds', $this->delay));
                }
            }
        };
        $driver->setLogger($logger);

        $context = $store->findActiveContext($initial->id, $clock);
        self::assertTrue($logger->advanced, 'The delayed read must be reached.');
        self::assertSame($active, $context !== null);
        if ($context !== null) {
            self::assertTrue($initial->subjectId->equals($context->subjectId));
        }
        self::assertSame(1, $database->select()->from('auth_refresh_tokens')->where('consumed_at', null)->where('revoked_at', null)->count());
    }

    #[DataProvider('delays')]
    public function testRotationCannotAuthorizeAfterPresentedTokenExpires(
        string $boundary,
        int $delay,
        RefreshTokenRotationStatus $expected,
    ): void {
        if (!extension_loaded('pdo_sqlite')) {
            self::markTestSkipped('pdo_sqlite is required.');
        }

        $database = SqliteDatabaseFixture::create();
        $clock = new FrozenClock(1000, 'UTC');
        $store = new DatabaseRefreshTokenStore($database);
        $initial = new RefreshToken(
            str_repeat('a', 64),
            Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789abc'),
            str_repeat('b', 64),
            new AuthenticationEvidence(['password']),
            1030,
            2000,
        );
        $store->storeInitial($initial);
        $successor = str_repeat('c', 64);
        $driver = $database->getDriver(DatabaseInterface::WRITE);
        self::assertInstanceOf(LoggerAwareInterface::class, $driver);

        $logger = new class($clock, $boundary, $delay) extends AbstractLogger {
            public bool $advanced = false;

            public function __construct(
                private FrozenClock $clock,
                private string $boundary,
                private int $delay,
            ) {}

            public function log($level, string|\Stringable $message, array $context = []): void
            {
                $sql = (string) $message;
                $matches = match ($this->boundary) {
                    'family lock' => str_starts_with($sql, 'UPDATE') && str_contains($sql, 'auth_refresh_token_families'),
                    'token claim' => str_starts_with($sql, 'UPDATE') && str_contains($sql, 'auth_refresh_tokens'),
                    'commit' => str_starts_with($sql, 'Commit transaction'),
                    default => false,
                };
                if (!$this->advanced && $matches) {
                    $this->advanced = true;
                    $this->clock->advance(sprintf('+%d seconds', $this->delay));
                }
            }
        };
        $driver->setLogger($logger);

        $result = $store->rotateAtomically($initial->id, $successor, 1500, $clock);

        self::assertTrue($logger->advanced, 'The delayed storage boundary must be reached.');
        self::assertSame($expected, $result->status);
        if ($expected === RefreshTokenRotationStatus::Rotated) {
            self::assertNotNull($result->token);
            self::assertSame($successor, $result->token->id);
            self::assertNotNull($store->findActiveContext($successor, $clock));
        } else {
            self::assertNull($result->token);
            self::assertNull($store->findActiveContext($successor, $clock));
        }
        self::assertNull($store->findActiveContext($initial->id, $clock));
    }
}
