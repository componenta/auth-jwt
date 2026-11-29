<?php

declare(strict_types=1);

namespace Componenta\Auth\Jwt;

use Componenta\Auth\Http\BearerCredential;

/** A signed bearer and its exact NumericDate lifetime. */
final readonly class IssuedAccessToken implements \JsonSerializable
{
    public function __construct(
        #[\SensitiveParameter]
        public string $token,
        public int $issuedAt,
        public int $expiresAt,
    ) {
        BearerCredential::assertValid($this->token);
        if ($this->expiresAt <= $this->issuedAt || $this->expiresAt - $this->issuedAt > 86400) {
            throw new \InvalidArgumentException('Issued access token lifetime is invalid.');
        }
    }

    /** Remaining seconds, bounded by the original lifetime even on clock regression. */
    public function remainingLifetime(int $now): int
    {
        $observed = max($this->issuedAt, $now);
        return $observed >= $this->expiresAt ? 0 : $this->expiresAt - $observed;
    }

    /** @return array{token: string, issuedAt: int, expiresAt: int} */
    public function __debugInfo(): array
    {
        return ['token' => '[REDACTED]', 'issuedAt' => $this->issuedAt, 'expiresAt' => $this->expiresAt];
    }

    /** @return array{token: string, issuedAt: int, expiresAt: int} */
    #[\Override]
    public function jsonSerialize(): array
    {
        return $this->__debugInfo();
    }
}
