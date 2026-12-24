<?php

declare(strict_types=1);

namespace Componenta\Auth\Jwt\Tests;

use Componenta\Auth\AuthenticationEvidence;
use Componenta\Auth\Jwt\DatabaseRefreshTokenStore;
use Componenta\Auth\Jwt\Denied\TokenFamilyCompromised;
use Componenta\Auth\Jwt\JwtConfig;
use Componenta\Auth\Jwt\RefreshToken;
use Componenta\Auth\Jwt\RefreshTokenGenerator;
use Componenta\Auth\Jwt\RefreshTokenManager;
use Componenta\Auth\Jwt\RevokeHandler;
use Componenta\Auth\Jwt\Tests\Support\SqliteDatabaseFixture;
use Componenta\Clock\FrozenClock;
use Componenta\Identity\UuidFactory;
use Nyholm\Psr7\Factory\Psr17Factory;
use Nyholm\Psr7\ServerRequest;
use PHPUnit\Framework\TestCase;

final class RefreshLifecycleTest extends TestCase
{
    public function testRepeatedRevocationOnlyEndsTheSelectedFamily(): void
    {
        $manager = self::manager();
        $subject = (new UuidFactory())->generate();
        $evidence = new AuthenticationEvidence(['password']);
        $token = $manager->issue($subject, $evidence);
        $other = $manager->issue($subject, $evidence);
        $handler = new RevokeHandler($manager, new Psr17Factory());
        $request = (new ServerRequest('POST', '/revoke'))->withParsedBody(['refresh_token' => $token->id]);

        for ($attempt = 0; $attempt < 2; ++$attempt) {
            $response = $handler->handle($request);

            self::assertSame(200, $response->getStatusCode());
            self::assertSame('', (string) $response->getBody());
            self::assertSame('no-store', $response->getHeaderLine('Cache-Control'));
            self::assertFalse($response->hasHeader('Content-Type'));
            self::assertNull($manager->findActiveContext($token->id));
            self::assertTrue($manager->isGrantCurrent($other));
        }
    }

    public function testReusingARotatedTokenInvalidatesItsSuccessor(): void
    {
        $manager = self::manager();
        $token = $manager->issue((new UuidFactory())->generate(), new AuthenticationEvidence(['password']));
        $successor = $manager->rotate($token->id);
        self::assertInstanceOf(RefreshToken::class, $successor);
        self::assertTrue($manager->isGrantCurrent($successor));

        $denial = $manager->rotate($token->id);

        self::assertInstanceOf(TokenFamilyCompromised::class, $denial);
        self::assertSame('token_family_compromised', $denial->code);
        self::assertFalse($manager->isGrantCurrent($successor));
    }

    private static function manager(): RefreshTokenManager
    {
        if (!extension_loaded('pdo_sqlite')) {
            self::markTestSkipped('pdo_sqlite is required.');
        }

        return new RefreshTokenManager(
            new DatabaseRefreshTokenStore(SqliteDatabaseFixture::create()),
            new RefreshTokenGenerator(),
            new JwtConfig('https://issuer.example', 'api'),
            new FrozenClock(1000, 'UTC'),
        );
    }
}
