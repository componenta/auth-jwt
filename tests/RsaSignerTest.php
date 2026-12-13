<?php

declare(strict_types=1);

namespace Componenta\Auth\Jwt\Tests;

use Componenta\Auth\Jwt\Claims;
use Componenta\Auth\Jwt\HmacSigner;
use Componenta\Auth\Jwt\RsaSigner;
use PHPUnit\Framework\TestCase;

final class RsaSignerTest extends TestCase
{
    public function testRejectsWeakRsaKey(): void
    {
        [$public, $private] = self::keyPair(1024);

        $this->expectException(\InvalidArgumentException::class);

        new RsaSigner($public, $private);
    }

    public function testRejectsMismatchedRsaKeyPair(): void
    {
        [, $private] = self::keyPair(2048);
        [$otherPublic] = self::keyPair(2048);

        $this->expectException(\InvalidArgumentException::class);

        new RsaSigner($otherPublic, $private);
    }

    public function testAcceptsMatchingStrongRsaKeyPair(): void
    {
        [$public, $private] = self::keyPair(2048);

        self::assertInstanceOf(
            RsaSigner::class,
            new RsaSigner($public, $private),
        );
    }

    public function testNumericClaimNamesRoundTripThroughRsa(): void
    {
        [$public, $private] = self::keyPair(2048);
        $signer = new RsaSigner($public, $private);
        $claims = new Claims('subject', 1000, 1100, 'issuer', 'audience', custom: ['42' => 'value']);

        $parsed = $signer->parse($signer->sign($claims));

        self::assertNotNull($parsed);
        self::assertSame('value', $parsed->custom['42']);
    }

    public function testBothSignersPreserveTheCompleteClaimsIncludingNotBefore(): void
    {
        [$public, $private] = self::keyPair(2048);
        $claims = new Claims(
            subject: 'subject',
            issuedAt: 1000,
            expiresAt: 1100,
            issuer: 'issuer',
            audience: 'audience',
            type: 'custom+jwt',
            notBefore: 1020,
            custom: ['scope' => ['read', 'write'], '42' => 'value'],
        );

        foreach ([new HmacSigner(str_repeat('test', 8)), new RsaSigner($public, $private)] as $signer) {
            self::assertEquals($claims, $signer->parse($signer->sign($claims)));
        }
    }

    public function testVerificationOnlySignerRefusesToSign(): void
    {
        [$public] = self::keyPair(2048);
        $signer = new RsaSigner($public);

        $this->expectException(\LogicException::class);
        $this->expectExceptionMessage('Cannot sign without a private key.');

        $signer->sign(new Claims('subject', 1000, 1100, 'issuer', 'audience'));
    }

    public function testRsaDebugOutputDoesNotExposePrivateKey(): void
    {
        [$public, $private] = self::keyPair(2048);
        $signer = new RsaSigner($public, $private);

        ob_start();
        try {
            var_dump($signer);
            $debug = ob_get_contents();
        } finally {
            ob_end_clean();
        }

        self::assertIsString($debug);
        self::assertStringNotContainsString($private, $debug);
    }

    /** @return array{non-empty-string, non-empty-string} */
    private static function keyPair(int $bits): array
    {
        $key = openssl_pkey_new([
            'private_key_type' => OPENSSL_KEYTYPE_RSA,
            'private_key_bits' => $bits,
        ]);

        if (!$key instanceof \OpenSSLAsymmetricKey) {
            throw new \RuntimeException('Could not generate RSA key.');
        }

        $private = '';
        if (!openssl_pkey_export($key, $private) || $private === '') {
            throw new \RuntimeException('Could not export RSA private key.');
        }

        $details = openssl_pkey_get_details($key);
        $public = is_array($details) ? ($details['key'] ?? null) : null;

        if (!is_string($public) || $public === '') {
            throw new \RuntimeException('Could not export RSA public key.');
        }

        /** @var non-empty-string $public */
        /** @var non-empty-string $private */
        return [$public, $private];
    }
}
