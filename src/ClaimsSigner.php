<?php

declare(strict_types=1);

namespace Componenta\Auth\Jwt;

use Componenta\Auth\Http\BearerCredential;
use DateTimeImmutable;
use Lcobucci\JWT\Configuration;
use Lcobucci\JWT\Token\RegisteredClaims;

/** @internal Signs claims with a configuration selected by a built-in signer. */
final class ClaimsSigner
{
    private function __construct() {}

    public static function sign(
        #[\SensitiveParameter]
        Configuration $configuration,
        #[\SensitiveParameter]
        Claims $claims,
    ): string {
        /** @var non-empty-string $subject */
        $subject = $claims->subject;
        /** @var non-empty-string $issuer */
        $issuer = $claims->issuer;
        /** @var non-empty-string $audience */
        $audience = $claims->audience;

        $builder = $configuration->builder()
            ->withHeader('typ', $claims->type)
            ->relatedTo($subject)
            ->issuedBy($issuer)
            ->permittedFor($audience)
            ->issuedAt(new DateTimeImmutable('@' . $claims->issuedAt))
            ->expiresAt(new DateTimeImmutable('@' . $claims->expiresAt));

        if ($claims->notBefore !== null) {
            $builder = $builder->canOnlyBeUsedAfter(
                new DateTimeImmutable('@' . $claims->notBefore),
            );
        }

        foreach ($claims->custom as $name => $value) {
            $name = (string) $name;
            if ($name === '' || in_array($name, RegisteredClaims::ALL, true)) {
                throw new \InvalidArgumentException(sprintf(
                    'Custom claim "%s" cannot replace a registered claim.',
                    $name,
                ));
            }

            /** @var non-empty-string $name */
            $builder = $builder->withClaim($name, $value);
        }

        $token = $builder
            ->getToken($configuration->signer(), $configuration->signingKey())
            ->toString();
        BearerCredential::assertValid($token);

        return $token;
    }
}
