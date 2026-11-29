<?php

declare(strict_types=1);

namespace Componenta\Auth\Jwt\Tests;

use Componenta\Auth\AuthenticationEvidence;
use Componenta\Auth\Jwt\AccessTokenIssuer;
use Componenta\Auth\Jwt\DatabaseRefreshTokenStore;
use Componenta\Auth\Jwt\HmacSigner;
use Componenta\Auth\Jwt\JwtConfig;
use Componenta\Auth\Jwt\RefreshTokenGenerator;
use Componenta\Auth\Jwt\RefreshTokenManager;
use Componenta\Auth\Jwt\TokenPairResponse;
use Componenta\Auth\Jwt\SignerInterface;
use Componenta\Auth\Jwt\Tests\Support\SqliteDatabaseFixture;
use Componenta\Clock\FrozenClock;
use Componenta\Identity\IdentityInterface;
use Componenta\Identity\UuidFactory;
use Componenta\Identity\UuidInterface;
use Cycle\Database\DatabaseInterface;
use Nyholm\Psr7\Factory\Psr17Factory;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Log\AbstractLogger;
use Psr\Log\LoggerAwareInterface;

final class RefreshIssuanceExpiryTest extends TestCase
{
    public function testSigningFailureDoesNotLeaveAnActiveInitialGrant(): void
    {
        if (!extension_loaded('pdo_sqlite')) {
            self::markTestSkipped('pdo_sqlite is required.');
        }

        $database = SqliteDatabaseFixture::create();
        $clock = new FrozenClock(1000, 'UTC');
        $config = new JwtConfig(issuer: 'https://issuer.example', audience: 'api');
        $tokens = new RefreshTokenManager(new DatabaseRefreshTokenStore($database), new RefreshTokenGenerator(), $config, $clock);
        $identity = new readonly class((new UuidFactory())->generate()) implements IdentityInterface {
            public function __construct(public UuidInterface $uuid) {}
        };
        $failure = new \RuntimeException('Synthetic signing failure.');
        $signer = $this->createMock(SignerInterface::class);
        $signer->expects(self::once())->method('sign')->willThrowException($failure);
        $issuer = new TokenPairResponse(new AccessTokenIssuer($signer, $config, $clock), $tokens, $config, new Psr17Factory());

        try {
            $issuer->create($identity, new AuthenticationEvidence(['password']));
            self::fail('Signing failure must propagate.');
        } catch (\RuntimeException $exception) {
            self::assertSame($failure, $exception);
        }

        self::assertSame(0, $database->select()->from('auth_refresh_tokens')
            ->where('revoked_at', null)->where('consumed_at', null)->count());
    }

    /** @return iterable<string, array{int, bool}> */
    public static function issuanceDelays(): iterable
    {
        yield 'past original access lifetime' => [61, true];
        yield 'before refresh expiry' => [299, true];
        yield 'at refresh expiry' => [300, false];
        yield 'after refresh expiry' => [301, false];
    }

    #[DataProvider('issuanceDelays')]
    public function testTokenPairRequiresAnUnexpiredStoredRefreshGrant(int $delay, bool $accepted): void
    {
        if (!extension_loaded('pdo_sqlite')) {
            self::markTestSkipped('pdo_sqlite is required.');
        }

        $database = SqliteDatabaseFixture::create();
        $clock = new FrozenClock(1000, 'UTC');
        $config = new JwtConfig(
            issuer: 'https://issuer.example', audience: 'api',
            accessTtl: 60, refreshTtl: 300, clockSkew: 0, refreshFamilyTtl: 600,
        );
        $tokens = new RefreshTokenManager(new DatabaseRefreshTokenStore($database), new RefreshTokenGenerator(), $config, $clock);
        $signer = new HmacSigner(str_repeat('s', 32));
        $identity = new readonly class((new UuidFactory())->generate()) implements IdentityInterface {
            public function __construct(public UuidInterface $uuid) {}
        };
        $driver = $database->getDriver(DatabaseInterface::WRITE);
        self::assertInstanceOf(LoggerAwareInterface::class, $driver);
        $logger = new class($clock, $delay) extends AbstractLogger {
            public bool $advanced = false;
            public function __construct(private FrozenClock $clock, private int $delay) {}
            public function log($level, string|\Stringable $message, array $context = []): void
            {
                if (!$this->advanced && (string) $message === 'Commit transaction') {
                    $this->advanced = true;
                    $this->clock->advance(sprintf('+%d seconds', $this->delay));
                }
            }
        };
        $driver->setLogger($logger);
        $issuer = new TokenPairResponse(new AccessTokenIssuer($signer, $config, $clock), $tokens, $config, new Psr17Factory());
        $response = null;
        $failure = null;

        try {
            $response = $issuer->create($identity, new AuthenticationEvidence(['password']));
        } catch (\RuntimeException $exception) {
            $failure = $exception;
        }

        self::assertTrue($logger->advanced);
        self::assertSame($accepted ? 1 : 0, $database->select()->from('auth_refresh_tokens')
            ->where('revoked_at', null)->where('consumed_at', null)->count());
        if (!$accepted) {
            self::assertNull($response);
            self::assertInstanceOf(\RuntimeException::class, $failure);
            self::assertSame('Refresh token expired before issuance completed.', $failure->getMessage());
            return;
        }

        self::assertNull($failure);
        self::assertNotNull($response);
        self::assertSame(200, $response->getStatusCode());
        $body = json_decode((string) $response->getBody(), true, flags: JSON_THROW_ON_ERROR);
        self::assertIsArray($body);
        self::assertIsString($body['access_token']);
        self::assertIsString($body['refresh_token']);
        $claims = $signer->parse($body['access_token']);
        self::assertNotNull($claims);
        self::assertSame(1000 + $delay, $claims->issuedAt);
        self::assertSame(1060 + $delay, $claims->expiresAt);
        self::assertSame(60, $body['expires_in']);
        self::assertNotNull($tokens->findActiveContext($body['refresh_token']));
    }
}
