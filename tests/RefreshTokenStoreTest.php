<?php

declare(strict_types=1);

namespace Componenta\Auth\Jwt\Tests;

use Componenta\Auth\AuthenticationEvidence;
use Componenta\Auth\Jwt\DatabaseRefreshTokenHousekeeper;
use Componenta\Auth\Jwt\DatabaseRefreshTokenStore;
use Componenta\Auth\Jwt\DatabaseRefreshTokenStoreConfig;
use Componenta\Auth\Jwt\RefreshToken;
use Componenta\Auth\Jwt\RefreshTokenRotationStatus;
use Componenta\Auth\Jwt\Tests\Support\SqliteDatabaseFixture;
use Componenta\Clock\FrozenClock;
use Componenta\Identity\Uuid;
use PHPUnit\Framework\TestCase;

final class RefreshTokenStoreTest extends TestCase
{
    public function testStoreConfigurationAcceptsQualifiedTableNames(): void
    {
        $config = new DatabaseRefreshTokenStoreConfig(tokenTable: 'tenant.tokens', familyTable: 'tenant.families');

        self::assertSame('tenant.tokens', $config->tokenTable);
        self::assertSame('tenant.families', $config->familyTable);
    }

    public function testReadsLegacyFamilyEvidenceAndRejectsMixedValues(): void
    {
        self::requireSqlite();
        $database = SqliteDatabaseFixture::create();
        $store = new DatabaseRefreshTokenStore($database);
        $clock = new FrozenClock(1000, 'UTC');
        $token = new RefreshToken(
            id: str_repeat('a', 64),
            subjectId: Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789abc'),
            familyId: str_repeat('b', 64),
            evidence: new AuthenticationEvidence(['password']),
            expiresAt: 1500,
            familyExpiresAt: 2000,
        );
        $store->storeInitial($token);
        $database->update('auth_refresh_token_families')
            ->where('family_id', $token->familyId)
            ->values(['evidence' => '{"methods":{"2":"otp.email"},"capabilities":[]}'])
            ->run();

        $context = $store->findActiveContext($token->id, $clock);
        self::assertNotNull($context);
        self::assertSame(['otp.email'], $context->evidence->methods);
        self::assertSame([], $context->evidence->capabilities);

        $database->update('auth_refresh_token_families')
            ->where('family_id', $token->familyId)
            ->values(['evidence' => '{"methods":["password"],"capabilities":[null]}'])
            ->run();

        $this->expectException(\UnexpectedValueException::class);
        $this->expectExceptionMessage('Persisted refresh authentication evidence is invalid.');
        $store->findActiveContext($token->id, $clock);
    }

    public function testRotationPreservesEvidenceAndReplayCompromisesFamily(): void
    {
        self::requireSqlite();
        $store = new DatabaseRefreshTokenStore(
            SqliteDatabaseFixture::create(),
        );
        $subject = Uuid::fromString(
            '018f6d5d-3f7a-7a9b-8c2f-123456789abc',
        );
        $evidence = new AuthenticationEvidence(
            ['webauthn'],
            ['user_verified', 'phishing_resistant'],
        );
        $initial = new RefreshToken(
            id: str_repeat('a', 64),
            subjectId: $subject,
            familyId: str_repeat('b', 64),
            evidence: $evidence,
            expiresAt: 1500,
            familyExpiresAt: 2000,
        );
        $store->storeInitial($initial);

        $context = $store->findActiveContext($initial->id, new FrozenClock(1000, 'UTC'));
        self::assertNotNull($context);
        self::assertSame($evidence->methods, $context->evidence->methods);

        $rotated = $store->rotateAtomically(
            $initial->id,
            str_repeat('c', 64),
            3000,
            new FrozenClock(1001, 'UTC'),
        );

        self::assertSame(
            RefreshTokenRotationStatus::Rotated,
            $rotated->status,
        );
        self::assertSame(
            $evidence->capabilities,
            $rotated->token?->evidence->capabilities,
        );
        self::assertSame(2000, $rotated->token?->expiresAt);
        self::assertSame(2000, $rotated->token?->familyExpiresAt);

        $replay = $store->rotateAtomically(
            $initial->id,
            str_repeat('d', 64),
            4000,
            new FrozenClock(1002, 'UTC'),
        );

        self::assertSame(
            RefreshTokenRotationStatus::Reused,
            $replay->status,
        );
        self::assertNull(
            $store->findActiveContext(str_repeat('c', 64), new FrozenClock(1003, 'UTC')),
        );
    }

    public function testExpiredFamilyCannotBeExtendedByRotation(): void
    {
        self::requireSqlite();
        $store = new DatabaseRefreshTokenStore(
            SqliteDatabaseFixture::create(),
        );
        $subject = Uuid::fromString(
            '018f6d5d-3f7a-7a9b-8c2f-123456789abc',
        );
        $initial = new RefreshToken(
            id: str_repeat('a', 64),
            subjectId: $subject,
            familyId: str_repeat('b', 64),
            evidence: new AuthenticationEvidence(['password']),
            expiresAt: 1500,
            familyExpiresAt: 1500,
        );
        $store->storeInitial($initial);

        self::assertNull($store->findActiveContext($initial->id, new FrozenClock(1500, 'UTC')));
        self::assertSame(
            RefreshTokenRotationStatus::Expired,
            $store->rotateAtomically(
                $initial->id,
                str_repeat('c', 64),
                3000,
                new FrozenClock(1500, 'UTC'),
            )->status,
        );
    }

    public function testCleanupRefreshesFamilyLockNonceAndRemovesExpiredHistory(): void
    {
        self::requireSqlite();
        $database = SqliteDatabaseFixture::create();
        $store = new DatabaseRefreshTokenStore($database);
        $housekeeper = new DatabaseRefreshTokenHousekeeper($database);
        $initial = new RefreshToken(
            id: str_repeat('a', 64),
            subjectId: Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789abc'),
            familyId: str_repeat('b', 64),
            evidence: new AuthenticationEvidence(['password']),
            expiresAt: 1500,
            familyExpiresAt: 2000,
        );
        $store->storeInitial($initial);

        $before = $database->select('lock_nonce')
            ->from('auth_refresh_token_families')->run()->fetch();
        self::assertIsArray($before);
        self::assertIsString($before['lock_nonce']);
        self::assertMatchesRegularExpression('/\A[a-f0-9]{32}\z/D', $before['lock_nonce']);

        self::assertSame(0, $housekeeper->cleanup(1500));
        self::assertSame([], $database->select('token_hash')->from('auth_refresh_tokens')->run()->fetchAll());
        $after = $database->select('lock_nonce')
            ->from('auth_refresh_token_families')->run()->fetch();
        self::assertIsArray($after);
        self::assertIsString($after['lock_nonce']);
        self::assertMatchesRegularExpression('/\A[a-f0-9]{32}\z/D', $after['lock_nonce']);
        self::assertNotSame($before['lock_nonce'], $after['lock_nonce']);

        self::assertSame(1, $housekeeper->cleanup(2000));
        self::assertSame(0, $housekeeper->cleanup(2000));
        self::assertSame([], $database->select('lock_nonce')->from('auth_refresh_token_families')->run()->fetchAll());
    }

    public function testStoreRejectsNonCanonicalSuccessorWithoutConsumingThePresentedToken(): void
    {
        self::requireSqlite();
        $store = new DatabaseRefreshTokenStore(SqliteDatabaseFixture::create());
        $clock = new FrozenClock(1000, 'UTC');
        $initial = new RefreshToken(
            str_repeat('a', 64),
            Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789abc'),
            str_repeat('b', 64),
            new AuthenticationEvidence(['password']),
            1500,
            2000,
        );
        $store->storeInitial($initial);

        foreach ([str_repeat('c', 62), str_repeat('c', 66), str_repeat('C', 64)] as $invalid) {
            try {
                $store->rotateAtomically($initial->id, $invalid, 1800, $clock);
                self::fail('The store accepted an invalid successor credential.');
            } catch (\InvalidArgumentException $exception) {
                self::assertSame('Successor refresh token ID is invalid.', $exception->getMessage());
            }
            self::assertNotNull($store->findActiveContext($initial->id, $clock));
        }

        $successor = $store->rotateAtomically($initial->id, str_repeat('c', 64), 1800, $clock);
        self::assertSame(RefreshTokenRotationStatus::Rotated, $successor->status);
        self::assertNotNull($store->findActiveContext(str_repeat('c', 64), $clock));
    }

    private static function requireSqlite(): void
    {
        if (!extension_loaded('pdo_sqlite')) {
            self::markTestSkipped('pdo_sqlite is required.');
        }
    }
}
