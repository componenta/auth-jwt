<?php

declare(strict_types=1);

namespace Componenta\Auth\Jwt;

use Componenta\Identity\UuidInterface;
use Psr\Clock\ClockInterface;

interface RefreshTokenStoreInterface
{
    public function storeInitial(
        #[\SensitiveParameter]
        RefreshToken $token,
    ): void;

    /** Read the deadline using the supplied clock after authoritative storage reads. */
    public function findActiveContext(
        #[\SensitiveParameter]
        string $tokenId,
        ClockInterface $clock,
    ): ?RefreshTokenContext;

    /**
     * Claim a live token and replace it atomically. Recheck deadlines after
     * serialization and completion of the claim; a late claim must not return
     * a usable successor. Use the same clock as the issuer.
     */
    public function rotateAtomically(
        #[\SensitiveParameter]
        string $presentedTokenId,
        #[\SensitiveParameter]
        string $successorTokenId,
        int $successorExpiresAt,
        ClockInterface $clock,
    ): RefreshTokenRotationResult;

    public function revoke(
        #[\SensitiveParameter]
        string $tokenId,
        int $revokedAt,
    ): void;

    public function revokeAllForSubject(
        UuidInterface $subjectId,
        int $revokedAt,
    ): void;
}
