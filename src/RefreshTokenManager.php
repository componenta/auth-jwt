<?php

declare(strict_types=1);

namespace Componenta\Auth\Jwt;

use Componenta\Auth\AuthenticationEvidence;
use Componenta\Auth\DeniedReasonInterface;
use Componenta\Auth\Jwt\Denied\InvalidRefreshToken;
use Componenta\Auth\Jwt\Denied\RefreshTokenExpired;
use Componenta\Auth\Jwt\Denied\TokenFamilyCompromised;
use Componenta\Clock\Clock;
use Componenta\Identity\UuidInterface;
use Psr\Clock\ClockInterface;

final readonly class RefreshTokenManager
{
    public function __construct(
        private RefreshTokenStoreInterface $store,
        private RefreshTokenGenerator $generator,
        private JwtConfig $config,
        private ClockInterface $clock = new Clock(),
    ) {}

    public function issue(
        UuidInterface $subjectId,
        AuthenticationEvidence $evidence,
    ): RefreshToken {
        $now = $this->now();
        $token = new RefreshToken(
            id: $this->generator->generate(),
            subjectId: $subjectId,
            familyId: $this->generator->generate(),
            evidence: $evidence,
            expiresAt: $now + $this->config->refreshTtl,
            familyExpiresAt: $now + $this->config->refreshFamilyTtl,
            issuedAt: $now,
        );
        $this->store->storeInitial($token);

        try {
            $completedAt = max($now, $this->now());
        } catch (\Throwable $exception) {
            $this->store->revoke($token->id, $now);
            throw $exception;
        }

        if ($token->isExpired($completedAt)) {
            $this->store->revoke($token->id, $completedAt);

            throw new \RuntimeException('Refresh token expired before issuance completed.');
        }

        return $token;
    }

    public function findActiveContext(
        #[\SensitiveParameter]
        string $tokenId,
    ): ?RefreshTokenContext {
        if (!RefreshToken::validIdentifier($tokenId)) {
            return null;
        }

        return $this->store->findActiveContext($tokenId, $this->clock);
    }

    /**
     * Checks the active bearer against the clock and current stored grant.
     *
     * @phpstan-impure
     */
    public function isGrantCurrent(#[\SensitiveParameter] RefreshToken $token): bool
    {
        if ($token->revoked || $token->isExpired($this->now())) {
            return false;
        }

        $context = $this->findActiveContext($token->id);

        if (
            $context === null
            || !$context->subjectId->equals($token->subjectId)
            || $context->evidence->methods !== $token->evidence->methods
            || $context->evidence->capabilities !== $token->evidence->capabilities
        ) {
            return false;
        }

        $checkedAt = $this->now();

        return !$token->isExpired($checkedAt);
    }

    public function rotate(
        #[\SensitiveParameter]
        string $tokenId,
    ): RefreshToken|DeniedReasonInterface {
        if (!RefreshToken::validIdentifier($tokenId)) {
            return new InvalidRefreshToken();
        }

        $now = $this->now();
        $successorId = $this->generator->generate();
        $successorExpiresAt = $now + $this->config->refreshTtl;
        $result = $this->store->rotateAtomically(
            $tokenId,
            $successorId,
            $successorExpiresAt,
            $this->clock,
        );

        return match ($result->status) {
            RefreshTokenRotationStatus::Rotated => $this->successor(
                $result,
                $successorId,
                $successorExpiresAt,
                $now,
            ),
            RefreshTokenRotationStatus::Invalid => new InvalidRefreshToken(),
            RefreshTokenRotationStatus::Expired => new RefreshTokenExpired(),
            RefreshTokenRotationStatus::Reused => new TokenFamilyCompromised(),
        };
    }

    public function revoke(
        #[\SensitiveParameter]
        string $tokenId,
    ): void {
        if (RefreshToken::validIdentifier($tokenId)) {
            $this->store->revoke($tokenId, $this->now());
        }
    }

    /**
     * Revoke the family of an unpublished grant. If the injected clock has
     * failed, fall back to the grant's known issuance time so compensation
     * still reaches storage. The caller must discard the staged response.
     */
    public function revokeUnpublished(#[\SensitiveParameter] RefreshToken $token): void
    {
        try {
            $revokedAt = $this->now();
        } catch (\Throwable $exception) {
            $revokedAt = $token->issuedAt ?? throw $exception;
        }

        $this->store->revoke($token->id, $revokedAt);
    }

    public function revokeAllForSubject(UuidInterface $subjectId): void
    {
        $this->store->revokeAllForSubject($subjectId, $this->now());
    }

    private function successor(
        RefreshTokenRotationResult $result,
        string $expectedId,
        int $expectedExpiresAt,
        int $startedAt,
    ): RefreshToken|DeniedReasonInterface {
        try {
            $token = $result->token
                ?? throw new \LogicException(
                    'Rotated refresh result must contain successor.',
                );

            if (
                !hash_equals($expectedId, $token->id)
                || $token->expiresAt > $expectedExpiresAt
                || $token->expiresAt > $token->familyExpiresAt
                || $token->revoked
            ) {
                throw new \LogicException(
                    'Refresh store returned an invalid successor.',
                );
            }

            $completedAt = max($startedAt, $this->now());
        } catch (\Throwable $exception) {
            // The generated identifier is the only successor this operation
            // owns. A broken store may return an unrelated token identifier.
            $this->store->revoke($expectedId, $startedAt);
            throw $exception;
        }

        if ($token->isExpired($completedAt)) {
            $this->store->revoke($expectedId, $completedAt);

            return new RefreshTokenExpired();
        }

        // The manager owns the observation used for later compensation;
        // a custom store need not return in-memory issuance metadata.
        return new RefreshToken(
            $token->id, $token->subjectId, $token->familyId, $token->evidence,
            $token->expiresAt, $token->familyExpiresAt,
            issuedAt: $startedAt,
        );
    }

    /** @phpstan-impure */
    private function now(): int
    {
        $now = $this->clock->now()->getTimestamp();
        if ($now < 1) {
            throw new \UnexpectedValueException('Refresh operation time must be positive.');
        }

        return $now;
    }
}
