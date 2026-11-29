<?php

declare(strict_types=1);

namespace Componenta\Auth\Jwt\Tests;

use Componenta\Auth\AuthenticationEvidence;
use Componenta\Auth\Jwt\AccessTokenIssuer;
use Componenta\Auth\Jwt\Claims;
use Componenta\Auth\Jwt\HmacSigner;
use Componenta\Auth\Jwt\IssuedAccessToken;
use Componenta\Auth\Jwt\JwtConfig;
use Componenta\Auth\Jwt\SignerInterface;
use Componenta\Clock\FrozenClock;
use Componenta\Identity\IdentityInterface;
use Componenta\Identity\Uuid;
use Componenta\Identity\UuidInterface;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class AccessTokenCompletionTest extends TestCase
{
    /** @return iterable<string, array{bool, int, bool}> */
    public static function signingDelays(): iterable
    {
        foreach ([false, true] as $metadata) {
            yield [$metadata, 59, true];
            yield [$metadata, 60, false];
            yield [$metadata, 61, false];
        }
    }

    #[DataProvider('signingDelays')]
    public function testSigningCannotReturnAnExpiredAccessToken(bool $metadata, int $delay, bool $accepted): void
    {
        $clock = new FrozenClock(1000, 'UTC');
        $config = new JwtConfig('https://issuer.example', 'api', accessTtl: 60);
        $identity = new readonly class(Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789abc')) implements IdentityInterface {
            public function __construct(public UuidInterface $uuid) {}
        };
        $real = new HmacSigner(str_repeat('s', 32));
        $signer = $this->createMock(SignerInterface::class);
        $signer->expects(self::once())->method('sign')->willReturnCallback(
            static function (Claims $claims) use ($real, $clock, $delay): string {
                self::assertSame(1000, $claims->issuedAt);
                self::assertSame(1060, $claims->expiresAt);
                $token = $real->sign($claims);
                $clock->advance(sprintf('+%d seconds', $delay));
                return $token;
            },
        );
        $issuer = new AccessTokenIssuer($signer, $config, $clock);
        if (!$accepted) {
            $this->expectException(\RuntimeException::class);
            $this->expectExceptionMessage('Access token expired before publication completed.');
        }

        $proof = new AuthenticationEvidence(['password']);
        $result = $metadata ? $issuer->issueToken($identity, $proof) : $issuer->issue($identity, $proof);
        if ($result instanceof IssuedAccessToken) {
            self::assertSame(1, $issuer->assertCurrent($result));
            self::assertSame(60, $result->remainingLifetime(999));
            self::assertSame(0, $result->remainingLifetime(1060));
            self::assertStringNotContainsString($result->token, json_encode($result, JSON_THROW_ON_ERROR));
            $token = $result->token;
        } else {
            self::assertIsString($result);
            $token = $result;
        }
        $claims = $real->parse($token);
        self::assertNotNull($claims);
        self::assertSame(1060, $claims->expiresAt);
        self::assertSame($identity->uuid->toString(), $claims->subject);
    }
}
