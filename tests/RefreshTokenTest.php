<?php

declare(strict_types=1);

namespace Componenta\Auth\Jwt\Tests;

use Componenta\Auth\AuthenticationEvidence;
use Componenta\Auth\Jwt\RefreshToken;
use Componenta\Identity\Uuid;
use InvalidArgumentException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class RefreshTokenTest extends TestCase
{
    /** @return iterable<string, array{string, string, int, int, int|null, int|null, string}> */
    public static function invalidStates(): iterable
    {
        $id = str_repeat('a', 64);
        $family = str_repeat('b', 64);
        yield 'invalid bearer' => ['short', $family, 100, 200, null, null, 'token ID is invalid'];
        yield 'invalid family' => [$id, strtoupper($family), 100, 200, null, null, 'family ID is invalid'];
        yield 'expiry beyond family' => [$id, $family, 201, 200, null, null, 'bounded by its family'];
        yield 'invalid revocation' => [$id, $family, 100, 200, 0, null, 'revocation time must be positive'];
        yield 'expiry at issuance' => [$id, $family, 100, 200, null, 100, 'issuance time is invalid'];
    }

    #[DataProvider('invalidStates')]
    public function testRejectsAnInvalidPersistedToken(
        string $id,
        string $family,
        int $expires,
        int $familyExpires,
        ?int $revoked,
        ?int $issued,
        string $message,
    ): void {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage($message);

        new RefreshToken(
            $id, self::subject(), $family, new AuthenticationEvidence(['otp.email']),
            $expires, $familyExpires, $revoked, $issued,
        );
    }

    public function testRedactsCredentialsAndKeepsExpiryAndRevocationObservable(): void
    {
        $token = new RefreshToken(
            str_repeat('a', 64),
            self::subject(),
            str_repeat('b', 64),
            new AuthenticationEvidence(['otp.email']),
            100,
            100,
            revokedAt: 51,
            issuedAt: 50,
        );

        self::assertTrue($token->revoked);
        self::assertFalse($token->isExpired(99));
        self::assertTrue($token->isExpired(100));

        $debug = $token->__debugInfo();
        self::assertSame('[REDACTED]', $debug['id']);
        self::assertSame('[REDACTED]', $debug['familyId']);
        self::assertSame(self::subject()->toString(), $debug['subjectId']);
        self::assertSame(51, $debug['revokedAt']);
        self::assertSame($debug, json_decode(json_encode($token, JSON_THROW_ON_ERROR), true, flags: JSON_THROW_ON_ERROR));
    }

    private static function subject(): Uuid
    {
        return Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789abc');
    }
}
