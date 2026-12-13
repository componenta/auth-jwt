<?php

declare(strict_types=1);

namespace Componenta\Auth\Jwt;

use Lcobucci\JWT\Configuration;
use Lcobucci\JWT\Signer\Hmac;
use Lcobucci\JWT\Signer\Key\InMemory;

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
        return ClaimsSigner::sign($this->configuration, $claims);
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
