<?php

declare(strict_types=1);

namespace Componenta\Auth\Jwt;

use Componenta\Auth\Http\BearerCredential;
use DateTimeImmutable;
use Lcobucci\JWT\Configuration;
use Lcobucci\JWT\Signer\Hmac;
use Lcobucci\JWT\Signer\Key\InMemory;
use Lcobucci\JWT\Token\RegisteredClaims;

final readonly class HmacSigner implements SignerInterface
{
    private Configuration $configuration;

    public function __construct(
        #[\SensitiveParameter]
        string $secret,
        string $algorithm = 'HS256',
    ) {
        $signer = self::resolveSigner($algorithm);
        $minimum = match ($algorithm) {
            'HS256' => 32,
            'HS384' => 48,
            'HS512' => 64,
            default => throw new \InvalidArgumentException(sprintf(
                'Unsupported HMAC algorithm: %s. Supported: HS256, HS384, HS512',
                $algorithm,
            )),
        };

        if (strlen($secret) < $minimum) {
            throw new \InvalidArgumentException(sprintf(
                '%s secret must be at least %d bytes.',
                $algorithm,
                $minimum,
            ));
        }

        /** @var non-falsy-string $secret */
        $this->configuration = Configuration::forSymmetricSigner(
            $signer,
            InMemory::plainText($secret),
        );
    }

    /** @return array{algorithm: string, key: string} */
    public function __debugInfo(): array
    {
        return [
            'algorithm' => $this->configuration->signer()->algorithmId(),
            'key' => '[REDACTED]',
        ];
    }

    #[\Override]
    public function sign(Claims $claims): string
    {
        /** @var non-empty-string $subject */
        $subject = $claims->subject;
        /** @var non-empty-string $issuer */
        $issuer = $claims->issuer;
        /** @var non-empty-string $audience */
        $audience = $claims->audience;

        $builder = $this->configuration->builder()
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
            ->getToken($this->configuration->signer(), $this->configuration->signingKey())
            ->toString();
        BearerCredential::assertValid($token);

        return $token;
    }

    #[\Override]
    public function parse(
        #[\SensitiveParameter]
        string $token,
    ): ?Claims {
        return VerifiedClaimsParser::parse($this->configuration, $token);
    }

    private static function resolveSigner(string $algorithm): Hmac
    {
        return match ($algorithm) {
            'HS256' => new Hmac\Sha256(),
            'HS384' => new Hmac\Sha384(),
            'HS512' => new Hmac\Sha512(),
            default => throw new \InvalidArgumentException(sprintf(
                'Unsupported HMAC algorithm: %s. Supported: HS256, HS384, HS512',
                $algorithm,
            )),
        };
    }
}
