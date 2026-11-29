<?php

declare(strict_types=1);

namespace Componenta\Auth\Jwt;

use Componenta\Auth\AuthenticationEvidence;
use Componenta\Clock\Clock;
use Componenta\Identity\IdentityInterface;
use Psr\Clock\ClockInterface;

final readonly class AccessTokenIssuer
{
    public function __construct(
        private SignerInterface $signer,
        private JwtConfig $config,
        private ClockInterface $clock = new Clock(),
    ) {}

    /** @param array<array-key, mixed> $custom */
    public function issue(
        IdentityInterface $identity,
        AuthenticationEvidence $evidence,
        array $custom = [],
    ): string {
        return $this->issueToken($identity, $evidence, $custom)->token;
    }

    /** @param array<array-key, mixed> $custom */
    public function issueToken(
        IdentityInterface $identity,
        AuthenticationEvidence $evidence,
        array $custom = [],
    ): IssuedAccessToken {
        $now = $this->clock->now()->getTimestamp();
        $claims = new Claims(
            subject: $identity->uuid->toString(),
            issuedAt: $now,
            expiresAt: $now + $this->config->accessTtl,
            issuer: $this->config->issuer,
            audience: $this->config->audience,
            type: $this->config->type,
            custom: JwtEvidence::inject($custom, $evidence),
        );
        $token = new IssuedAccessToken(
            $this->signer->sign($claims),
            $claims->issuedAt,
            $claims->expiresAt,
        );
        $this->assertCurrent($token);

        return $token;
    }

    /** Returns the remaining lifetime at this observation; throws at expiry. */
    public function assertCurrent(#[\SensitiveParameter] IssuedAccessToken $token): int
    {
        $remaining = $token->remainingLifetime($this->clock->now()->getTimestamp());
        if ($remaining === 0) {
            throw new \RuntimeException('Access token expired before publication completed.');
        }

        return $remaining;
    }
}
