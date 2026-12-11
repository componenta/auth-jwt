<?php

declare(strict_types=1);

namespace Componenta\Auth\Jwt\Tests;

use Componenta\Auth\AuthenticationEvidence;
use Componenta\Auth\AuthenticationGuardInterface;
use Componenta\Auth\Http\DeniedResponseFactoryInterface;
use Componenta\Auth\Jwt\AccessTokenIssuer;
use Componenta\Auth\Jwt\DatabaseRefreshTokenStore;
use Componenta\Auth\Jwt\HmacSigner;
use Componenta\Auth\Jwt\JwtConfig;
use Componenta\Auth\Jwt\RefreshHandler;
use Componenta\Auth\Jwt\RefreshTokenGenerator;
use Componenta\Auth\Jwt\RefreshTokenManager;
use Componenta\Auth\Jwt\Tests\Support\SqliteDatabaseFixture;
use Componenta\Auth\Jwt\TokenPairResponse;
use Componenta\Clock\FrozenClock;
use Componenta\Identity\IdentityInterface;
use Componenta\Identity\IdentityProviderInterface;
use Componenta\Identity\UuidFactory;
use Componenta\Identity\UuidInterface;
use Nyholm\Psr7\Response;
use Nyholm\Psr7\ServerRequest;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Clock\ClockInterface;
use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\StreamInterface;

final class PublicationClockFailureTest extends TestCase
{
    /** @return iterable<string, array{string}> */
    public static function operations(): iterable
    {
        yield 'initial issuance' => ['issue'];
        yield 'refresh rotation' => ['refresh'];
    }

    #[DataProvider('operations')]
    public function testClockFailureDuringResponsePreparationDoesNotPreventFamilyRevocation(string $operation): void
    {
        if (!extension_loaded('pdo_sqlite')) {
            self::markTestSkipped('pdo_sqlite is required.');
        }
        $database = SqliteDatabaseFixture::create();
        $frozen = new FrozenClock(1000, 'UTC');
        $failure = new \RuntimeException('Synthetic clock outage.');
        $clock = new class($frozen, $failure) implements ClockInterface {
            public bool $failed = false;
            public function __construct(private FrozenClock $clock, private \RuntimeException $failure) {}
            public function now(): \DateTimeImmutable
            {
                if ($this->failed) {
                    throw $this->failure;
                }
                return $this->clock->now();
            }
        };
        $config = new JwtConfig('https://issuer.example', 'api');
        $store = new DatabaseRefreshTokenStore($database);
        $tokens = new RefreshTokenManager($store, new RefreshTokenGenerator(), $config, $clock);
        $identity = new readonly class((new UuidFactory())->generate()) implements IdentityInterface {
            public function __construct(public UuidInterface $uuid) {}
        };
        $proof = new AuthenticationEvidence(['password']);
        $access = new AccessTokenIssuer(new HmacSigner(str_repeat('s', 32)), $config, $clock);
        $body = '';
        $stream = $this->createStub(StreamInterface::class);
        $stream->method('isWritable')->willReturn(true);
        $stream->method('write')->willReturnCallback(
            static function (string $bytes) use ($clock, &$body): int {
                $body .= $bytes;
                $clock->failed = true;
                return strlen($bytes);
            },
        );
        $responses = $this->createStub(ResponseFactoryInterface::class);
        $responses->method('createResponse')->willReturn(new Response(200, [], $stream));
        if ($operation === 'issue') {
            $publish = static fn() => (new TokenPairResponse($access, $tokens, $config, $responses))->create($identity, $proof);
        } else {
            $initial = $tokens->issue($identity->uuid, $proof);
            $identities = $this->createStub(IdentityProviderInterface::class);
            $identities->method('findByUuid')->willReturn($identity);
            $guard = $this->createStub(AuthenticationGuardInterface::class);
            $guard->method('check')->willReturn(null);
            $denials = $this->createMock(DeniedResponseFactoryInterface::class);
            $denials->expects(self::never())->method('create');
            $handler = new RefreshHandler($tokens, $identities, $access, $config, $denials, $responses, $guard);
            $request = (new ServerRequest('POST', 'https://issuer.example/refresh'))->withParsedBody(['refresh_token' => $initial->id]);
            $publish = static fn() => $handler->handle($request);
        }

        $response = null;
        $observed = null;
        try {
            $response = $publish();
        } catch (\RuntimeException $exception) {
            $observed = $exception;
        }

        self::assertNull($response);
        self::assertTrue($clock->failed);
        self::assertSame($failure, $observed);
        $staged = json_decode($body, true, flags: JSON_THROW_ON_ERROR);
        self::assertIsString($staged['refresh_token']);
        self::assertSame(0, $database->select()->from('auth_refresh_tokens')->where('revoked_at', null)->count());
        $family = $database->select()->from('auth_refresh_token_families')->run()->fetch();
        self::assertIsArray($family);
        self::assertSame(1000, (int) $family['revoked_at']);
        $clock->failed = false;
        self::assertNull($tokens->findActiveContext($staged['refresh_token']));
    }
}
