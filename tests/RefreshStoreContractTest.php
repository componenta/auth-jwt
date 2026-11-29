<?php

declare(strict_types=1);

namespace Componenta\Auth\Jwt\Tests;

use Componenta\Auth\AuthenticationEvidence;
use Componenta\Auth\Jwt\Denied\RefreshTokenExpired;
use Componenta\Auth\Jwt\JwtConfig;
use Componenta\Auth\Jwt\RefreshToken;
use Componenta\Auth\Jwt\RefreshTokenGenerator;
use Componenta\Auth\Jwt\RefreshTokenManager;
use Componenta\Auth\Jwt\RefreshTokenRotationResult;
use Componenta\Auth\Jwt\RefreshTokenStoreInterface;
use Componenta\Clock\FrozenClock;
use Componenta\Identity\Uuid;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Clock\ClockInterface;

final class RefreshStoreContractTest extends TestCase
{
    /** @return iterable<string, array{string}> */
    public static function storeOutcomes(): iterable
    {
        foreach (['valid', 'foreign-id', 'excessive-expiry', 'revoked', 'expired', 'clock-failure', 'cleanup-failure'] as $mode) {
            yield $mode => [$mode];
        }
    }

    #[DataProvider('storeOutcomes')]
    public function testManagerValidatesAndCompensatesItsOwnSuccessor(string $mode): void
    {
        $clock = new FrozenClock(1000, 'UTC');
        $clockFailure = new \RuntimeException('Synthetic completion clock failure.');
        $cleanupFailure = new \RuntimeException('Synthetic compensation failure.');
        $failed = false;
        $reads = 0;
        $observedClock = $this->createStub(ClockInterface::class);
        $observedClock->method('now')->willReturnCallback(
            static function () use ($clock, $clockFailure, &$failed, &$reads): \DateTimeImmutable {
                ++$reads;
                if ($failed) {
                    throw $clockFailure;
                }
                return $clock->now();
            },
        );
        $config = new JwtConfig(issuer: 'https://issuer.example', audience: 'api', refreshTtl: 300);
        $subject = Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789abc');
        $proof = new AuthenticationEvidence(['password']);
        $presented = str_repeat('a', 64);
        $family = str_repeat('b', 64);
        $foreign = str_repeat('c', 64);
        $generated = null;
        $revoked = [];
        $store = $this->createMock(RefreshTokenStoreInterface::class);
        $store->expects(self::once())->method('rotateAtomically')->willReturnCallback(
            static function (string $id, string $next, int $expiry, ClockInterface $operationClock) use (
                $mode, $presented, $subject, $proof, $family, $foreign, $clock, $observedClock, &$generated, &$failed,
            ): RefreshTokenRotationResult {
                self::assertSame($presented, $id);
                self::assertSame($observedClock, $operationClock);
                self::assertSame(1300, $expiry);
                $generated = $next;
                if ($mode === 'expired' || $mode === 'cleanup-failure') {
                    $clock->advance('+300 seconds');
                } elseif ($mode === 'clock-failure') {
                    $failed = true;
                } else {
                    $clock->advance('+1 second');
                }

                return RefreshTokenRotationResult::rotated(new RefreshToken(
                    $mode === 'foreign-id' ? $foreign : $next,
                    $subject, $family, $proof,
                    $mode === 'excessive-expiry' ? $expiry + 1 : $expiry,
                    $expiry + 600,
                    $mode === 'revoked' ? 1001 : null,
                ));
            },
        );
        $store->expects($mode === 'valid' ? self::never() : self::once())->method('revoke')
            ->willReturnCallback(static function (string $id, int $at) use ($mode, &$generated, &$revoked, $cleanupFailure): void {
                self::assertSame($generated, $id);
                self::assertSame(in_array($mode, ['expired', 'cleanup-failure'], true) ? 1300 : 1000, $at);
                $revoked[] = $id;
                if ($mode === 'cleanup-failure') {
                    throw $cleanupFailure;
                }
            });
        $manager = new RefreshTokenManager($store, new RefreshTokenGenerator(), $config, $observedClock);
        $result = null;
        $error = null;
        try {
            $result = $manager->rotate($presented);
        } catch (\RuntimeException|\LogicException $exception) {
            $error = $exception;
        }

        self::assertIsString($generated);
        if ($mode === 'valid') {
            self::assertNull($error);
            self::assertInstanceOf(RefreshToken::class, $result);
            self::assertSame($generated, $result->id);
            self::assertSame([], $revoked);
            self::assertSame(2, $reads);
            return;
        }

        self::assertSame([$generated], $revoked);
        if ($mode === 'expired') {
            self::assertNull($error);
            self::assertInstanceOf(RefreshTokenExpired::class, $result);
        } elseif ($mode === 'cleanup-failure') {
            self::assertNull($result);
            self::assertSame($cleanupFailure, $error);
        } elseif ($mode === 'clock-failure') {
            self::assertNull($result);
            self::assertSame($clockFailure, $error);
            self::assertSame(2, $reads, 'Compensation must not read a failed clock again.');
        } else {
            self::assertNull($result);
            self::assertInstanceOf(\LogicException::class, $error);
            self::assertSame('Refresh store returned an invalid successor.', $error->getMessage());
        }
    }
}
