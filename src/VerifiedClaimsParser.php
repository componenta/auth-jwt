<?php

declare(strict_types=1);

namespace Componenta\Auth\Jwt;

use Componenta\Auth\Http\BearerCredential;
use Lcobucci\JWT\Configuration;
use Lcobucci\JWT\Encoding\CannotDecodeContent;
use Lcobucci\JWT\Token\InvalidTokenStructure;
use Lcobucci\JWT\Token\RegisteredClaims;
use Lcobucci\JWT\Token\UnsupportedHeaderFound;
use Lcobucci\JWT\UnencryptedToken;
use Lcobucci\JWT\Validation\Constraint\SignedWith;
use Lcobucci\JWT\Validation\ConstraintViolation;

/** @internal Shared verification boundary for the built-in JWT signers. */
final class VerifiedClaimsParser
{
    private function __construct() {}

    public static function parse(
        #[\SensitiveParameter]
        Configuration $configuration,
        #[\SensitiveParameter]
        string $token,
    ): ?Claims {
        if (!BearerCredential::isValid($token)) {
            return null;
        }

        try {
            try {
                /** @var non-empty-string $token */
                $parsed = $configuration->parser()->parse($token);
            } catch (CannotDecodeContent|InvalidTokenStructure|UnsupportedHeaderFound|\TypeError) {
                // Lcobucci 5.x also raises TypeError for some malformed
                // NumericDate values. Keep this compatibility catch confined
                // to decoding, never to key or signature verification.
                return null;
            }

            if (!$parsed instanceof UnencryptedToken || $parsed->headers()->has('crit')) {
                return null;
            }

            try {
                (new SignedWith($configuration->signer(), $configuration->verificationKey()))->assert($parsed);
            } catch (ConstraintViolation) {
                return null;
            }

            return self::extractClaims($parsed);
        } catch (\Throwable) {
            // Never chain upstream errors: they can contain raw JWT values
            // or key material. The caller still sees an infrastructure error.
            throw new \RuntimeException('JWT verification could not be completed.');
        }
    }

    private static function extractClaims(#[\SensitiveParameter] UnencryptedToken $token): ?Claims
    {
        $claims = $token->claims();
        // Lcobucci has already validated the encoding and signature. Read the
        // original JSON types so its date conversion cannot round down nbf.
        $json = base64_decode(strtr($claims->toString(), '-_', '+/'), true);
        $raw = $json === false ? null : json_decode($json, true, flags: JSON_THROW_ON_ERROR);
        if (!is_array($raw)) {
            return null;
        }

        $subject = $claims->get(RegisteredClaims::SUBJECT);
        $issuedAt = $raw[RegisteredClaims::ISSUED_AT] ?? null;
        $expiresAt = $raw[RegisteredClaims::EXPIRATION_TIME] ?? null;
        $issuer = $claims->get(RegisteredClaims::ISSUER);
        $audience = $claims->get(RegisteredClaims::AUDIENCE);
        $notBefore = null;
        if (array_key_exists(RegisteredClaims::NOT_BEFORE, $raw)) {
            $notBefore = $raw[RegisteredClaims::NOT_BEFORE];
            if (!is_int($notBefore)) {
                return null;
            }
        }
        $type = $token->headers()->get('typ');

        if (
            !is_string($subject) || $subject === ''
            || !is_int($issuedAt)
            || !is_int($expiresAt)
            || !is_string($issuer) || $issuer === ''
            || !is_array($audience) || count($audience) !== 1
            || !is_string($audience[0] ?? null) || $audience[0] === ''
            || !is_string($type) || $type === ''
        ) {
            return null;
        }

        $custom = [];
        foreach ($claims->all() as $name => $value) {
            if (!in_array($name, RegisteredClaims::ALL, true)) {
                $custom[$name] = $value;
            }
        }

        try {
            return new Claims(
                subject: $subject,
                issuedAt: $issuedAt,
                expiresAt: $expiresAt,
                issuer: $issuer,
                audience: $audience[0],
                type: $type,
                notBefore: $notBefore,
                custom: $custom,
            );
        } catch (\InvalidArgumentException) {
            return null;
        }
    }
}
