<?php

declare(strict_types=1);

namespace Componenta\Auth\Jwt\Tests;

use Componenta\Auth\AuthenticationEvidence;
use Componenta\Auth\AuthenticationGuardInterface;
use Componenta\Auth\DeniedReasonInterface;
use Componenta\Auth\Denied\InvalidCredentials;
use Componenta\Auth\Http\Exception\TransportException;
use Componenta\Auth\Http\DeniedResponseFactoryInterface;
use Componenta\Auth\Jwt\AccessTokenIssuer;
use Componenta\Auth\Jwt\DatabaseRefreshTokenStore;
use Componenta\Auth\Jwt\HmacSigner;
use Componenta\Auth\Jwt\JwtConfig;
use Componenta\Auth\Jwt\RefreshHandler;
use Componenta\Auth\Jwt\RefreshTokenGenerator;
use Componenta\Auth\Jwt\RefreshTokenManager;
use Componenta\Auth\Jwt\RefreshToken;
use Componenta\Auth\Jwt\RefreshTokenContext;
use Componenta\Auth\Jwt\RefreshTokenRotationResult;
use Componenta\Auth\Jwt\RefreshTokenStoreInterface;
use Componenta\Auth\Jwt\SignerInterface;
use Componenta\Auth\Jwt\Tests\Support\SqliteDatabaseFixture;
use Componenta\Clock\FrozenClock;
use Componenta\Identity\IdentityInterface;
use Componenta\Identity\IdentityProviderInterface;
use Componenta\Identity\UuidFactory;
use Componenta\Identity\UuidInterface;
use Nyholm\Psr7\Factory\Psr17Factory;
use Nyholm\Psr7\ServerRequest;
use Nyholm\Psr7\Response;
use Psr\Clock\ClockInterface;
use Psr\Http\Message\ResponseInterface;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class RefreshHandlerFailureTest extends TestCase
{
    public function testExceptionFromFinalGuardRevokesTheUnpublishedSuccessor(): void
    {
        if (!extension_loaded('pdo_sqlite')) {
            self::markTestSkipped('pdo_sqlite is required.');
        }
        $database = SqliteDatabaseFixture::create();
        $clock = new FrozenClock(1000, 'UTC');
        $config = new JwtConfig(issuer: 'https://issuer.example', audience: 'api');
        $store = new DatabaseRefreshTokenStore($database);
        $tokens = new RefreshTokenManager($store, new RefreshTokenGenerator(), $config, $clock);
        $identity = new class((new UuidFactory())->generate()) implements IdentityInterface {
            public function __construct(public readonly UuidInterface $uuid) {}
        };
        $identities = $this->createStub(IdentityProviderInterface::class);
        $identities->method('findByUuid')->willReturn($identity);
        $guard = new class implements AuthenticationGuardInterface {
            public int $calls = 0;
            public function check(IdentityInterface $identity, AuthenticationEvidence $evidence): ?DeniedReasonInterface
            {
                if (++$this->calls === 2) {
                    throw new \RuntimeException('The final admission check failed.');
                }
                return null;
            }
        };
        $responses = new Psr17Factory();
        $denials = $this->createStub(DeniedResponseFactoryInterface::class);
        $initial = $tokens->issue($identity->uuid, new AuthenticationEvidence(['password']));
        $handler = new RefreshHandler($tokens, $identities, new AccessTokenIssuer(new HmacSigner(str_repeat('s', 32)), $config, $clock), $config, $denials, $responses, $guard);

        try {
            $handler->handle((new ServerRequest('POST', 'https://issuer.example/refresh'))->withParsedBody(['refresh_token' => $initial->id]));
            self::fail('The guard failure must propagate.');
        } catch (\RuntimeException $exception) {
            self::assertSame('The final admission check failed.', $exception->getMessage());
        }

        self::assertSame(2, $guard->calls);
        self::assertSame(0, $database->select()->from('auth_refresh_tokens')->where('revoked_at', null)->where('consumed_at', null)->count(), 'No unpublished refresh credential may remain active.');
    }

    public function testSigningFailureCompensatesTheCommittedRefreshRotation(): void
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
        $initial = $tokens->issue($identity->uuid, new AuthenticationEvidence(['password']));
        $identities = $this->createStub(IdentityProviderInterface::class);
        $identities->method('findByUuid')->willReturn($identity);
        $guard = $this->createStub(AuthenticationGuardInterface::class);
        $guard->method('check')->willReturn(null);
        $failure = new \RuntimeException('Synthetic signing failure.');
        $signer = $this->createMock(SignerInterface::class);
        $signer->expects(self::once())->method('sign')->willThrowException($failure);
        $handler = new RefreshHandler(
            $tokens, $identities, new AccessTokenIssuer($signer, $config, $clock),
            $config, $this->createStub(DeniedResponseFactoryInterface::class), new Psr17Factory(), $guard,
        );

        try {
            $handler->handle((new ServerRequest('POST', 'https://issuer.example/refresh'))
                ->withParsedBody(['refresh_token' => $initial->id]));
            self::fail('Signing failure must propagate.');
        } catch (\RuntimeException $exception) {
            self::assertSame($failure, $exception);
        }

        self::assertNull($tokens->findActiveContext($initial->id));
        self::assertSame(0, $database->select()->from('auth_refresh_tokens')
            ->where('revoked_at', null)->where('consumed_at', null)->count());
    }

    /** @return iterable<string, array{int, bool}> */
    public static function admissionDelays(): iterable
    {
        yield 'past original access token lifetime' => [61, true];
        yield 'just before successor expires' => [299, true];
        yield 'at successor expiry' => [300, false];
        yield 'after successor expiry' => [301, false];
    }

    #[DataProvider('admissionDelays')]
    public function testAccessTokenLifetimeStartsAfterFinalAdmission(int $delay, bool $accepted): void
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
        $store = new DatabaseRefreshTokenStore($database);
        $tokens = new RefreshTokenManager($store, new RefreshTokenGenerator(), $config, $clock);
        $identity = new readonly class((new UuidFactory())->generate()) implements IdentityInterface {
            public function __construct(public UuidInterface $uuid) {}
        };
        $identities = $this->createStub(IdentityProviderInterface::class);
        $identities->method('findByUuid')->willReturn($identity);
        $guard = new class($clock, $delay) implements AuthenticationGuardInterface {
            public int $calls = 0;
            public function __construct(private FrozenClock $clock, private int $delay) {}
            public function check(IdentityInterface $identity, AuthenticationEvidence $evidence): ?DeniedReasonInterface
            {
                if (++$this->calls === 2) {
                    $this->clock->advance(sprintf('+%d seconds', $this->delay));
                }

                return null;
            }
        };
        $signer = new HmacSigner(str_repeat('s', 32));
        $initial = $tokens->issue($identity->uuid, new AuthenticationEvidence(['password']));
        $denials = $this->createStub(DeniedResponseFactoryInterface::class);
        $denials->method('create')->willReturn(new Response(401));
        $handler = new RefreshHandler(
            $tokens, $identities, new AccessTokenIssuer($signer, $config, $clock),
            $config, $denials, new Psr17Factory(), $guard,
        );

        $response = $handler->handle((new ServerRequest('POST', 'https://issuer.example/refresh'))
            ->withParsedBody(['refresh_token' => $initial->id]));

        self::assertSame($accepted ? 200 : 401, $response->getStatusCode());
        self::assertSame(2, $guard->calls);
        self::assertNull($tokens->findActiveContext($initial->id));
        if (!$accepted) {
            self::assertStringNotContainsString('access_token', (string) $response->getBody());
            self::assertSame(0, $database->select()->from('auth_refresh_tokens')
                ->where('revoked_at', null)->where('consumed_at', null)->count());
            return;
        }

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
        self::assertNull($tokens->findActiveContext($initial->id));
    }

    /** @return iterable<string, array{string}> */
    public static function finalDenialFailures(): iterable
    {
        yield 'normal denial' => ['denial'];
        yield 'denial response factory' => ['factory'];
        yield 'denial response headers' => ['headers'];
        yield 'revocation failure' => ['revoke'];
    }

    #[DataProvider('finalDenialFailures')]
    public function testFinalDenialAttemptsSuccessorRevocationExactlyOnce(string $mode): void
    {
        $clock = new FrozenClock(1000, 'UTC');
        $config = new JwtConfig(issuer: 'https://issuer.example', audience: 'api');
        $identity = new readonly class((new UuidFactory())->generate()) implements IdentityInterface {
            public function __construct(public UuidInterface $uuid) {}
        };
        $evidence = new AuthenticationEvidence(['password']);
        $presented = str_repeat('a', 64);
        $family = str_repeat('b', 64);
        $successor = null;
        $active = false;
        $revocationFailure = new \RuntimeException('Synthetic revocation failure.');
        $responseFailure = new \RuntimeException('Synthetic denial response failure.');

        $store = $this->createMock(RefreshTokenStoreInterface::class);
        $store->method('findActiveContext')->willReturnCallback(
            static function (string $id, ClockInterface $clock) use ($presented, $identity, $evidence, &$successor, &$active): ?RefreshTokenContext {
                return $id === $presented || ($active && $id === $successor)
                    ? new RefreshTokenContext($identity->uuid, $evidence)
                    : null;
            },
        );
        $store->expects(self::once())->method('rotateAtomically')->willReturnCallback(
            static function (string $oldId, string $newId, int $expiry, ClockInterface $clock) use ($presented, $family, $identity, $evidence, &$successor, &$active): RefreshTokenRotationResult {
                self::assertSame($presented, $oldId);
                $successor = $newId;
                $active = true;
                return RefreshTokenRotationResult::rotated(new RefreshToken(
                    $newId, $identity->uuid, $family, $evidence, $expiry, $expiry,
                ));
            },
        );
        $store->expects(self::once())->method('revoke')->willReturnCallback(
            static function (string $id, int $now) use (&$successor, &$active, $mode, $revocationFailure): void {
                self::assertSame($successor, $id);
                if ($mode === 'revoke') {
                    throw $revocationFailure;
                }
                $active = false;
            },
        );
        $tokens = new RefreshTokenManager($store, new RefreshTokenGenerator(), $config, $clock);
        $identities = $this->createStub(IdentityProviderInterface::class);
        $identities->method('findByUuid')->willReturn($identity);
        $guard = $this->createStub(AuthenticationGuardInterface::class);
        $reason = new InvalidCredentials();
        $guard->method('check')->willReturn(null, $reason);
        $denials = $this->createStub(DeniedResponseFactoryInterface::class);
        if ($mode === 'factory') {
            $denials->method('create')->willThrowException($responseFailure);
        } elseif ($mode === 'headers') {
            $response = $this->createStub(ResponseInterface::class);
            $response->method('withHeader')->willThrowException($responseFailure);
            $denials->method('create')->willReturn($response);
        } else {
            $denials->method('create')->willReturn(new Response(401));
        }
        $handler = new RefreshHandler(
            $tokens, $identities,
            new AccessTokenIssuer(new HmacSigner(str_repeat('s', 32)), $config, $clock),
            $config, $denials, new Psr17Factory(), $guard,
        );
        $request = (new ServerRequest('POST', 'https://issuer.example/refresh'))
            ->withParsedBody(['refresh_token' => $presented]);
        $response = null;
        $observed = null;

        try {
            $response = $handler->handle($request);
        } catch (\RuntimeException $exception) {
            $observed = $exception;
        }

        if ($mode === 'denial') {
            self::assertNull($observed);
            self::assertSame(401, $response?->getStatusCode());
            self::assertSame('no-store', $response->getHeaderLine('Cache-Control'));
        } elseif ($mode === 'headers') {
            self::assertInstanceOf(TransportException::class, $observed);
            self::assertSame('Could not apply authentication response headers.', $observed->getMessage());
            self::assertNull($observed->getPrevious());
            self::assertNull($response);
        } else {
            self::assertSame($mode === 'revoke' ? $revocationFailure : $responseFailure, $observed);
            self::assertNull($response);
        }

        self::assertIsString($successor);
        if ($mode !== 'revoke') {
            self::assertNull($tokens->findActiveContext($successor));
        }
    }
}
