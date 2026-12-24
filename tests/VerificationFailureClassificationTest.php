<?php

declare(strict_types=1);

namespace Componenta\Auth\Jwt\Tests;

use Componenta\Auth\Jwt\HmacSigner;
use Componenta\Auth\Jwt\VerifiedClaimsParser;
use Lcobucci\JWT\Configuration;
use Lcobucci\JWT\Parser;
use Lcobucci\JWT\Signer;
use Lcobucci\JWT\Signer\Hmac\Sha256;
use Lcobucci\JWT\Signer\Key\InMemory;
use Lcobucci\JWT\Signer\InvalidKeyProvided;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class VerificationFailureClassificationTest extends TestCase
{
    private const string KEY = 'synthetic-test-key-123456789012345';

    /** @return iterable<string, array{mixed}> */
    public static function invalidDates(): iterable
    {
        yield 'array' => [[]];
        yield 'object' => [(object) ['time' => 1000]];
        yield 'null' => [null];
        yield 'boolean' => [true];
        yield 'nonnumeric string' => ['not a timestamp'];
    }

    #[DataProvider('invalidDates')]
    public function testMalformedDateIsAnOrdinaryDenial(mixed $date): void
    {
        self::assertNull((new HmacSigner(self::KEY))->parse(self::token($date)));
    }

    /** @return iterable<string, array{string, string|float}> */
    public static function nonIntegerDates(): iterable
    {
        foreach (['iat' => 1000, 'exp' => 1100, 'nbf' => 1010] as $name => $time) {
            yield $name . ' numeric string' => [$name, (string) $time];
            yield $name . ' decimal notation' => [$name, (float) $time];
            yield $name . ' fractional second' => [$name, $time + 0.5];
        }
    }

    #[DataProvider('nonIntegerDates')]
    public function testDatesMustRepresentWholeSecondsWithoutCoercion(string $name, string|float $value): void
    {
        $signer = new HmacSigner(self::KEY);
        $token = self::token(1000, [$name => $value]);

        self::assertNull($signer->parse($token));
    }

    public function testValidSignatureAndClaimsStillRoundTrip(): void
    {
        $token = self::token(1000, ['nbf' => 1010, 'ref' => '~~~???']);
        $payload = explode('.', $token)[1];
        self::assertStringContainsString('-', $payload);
        self::assertStringContainsString('_', $payload);

        $claims = (new HmacSigner(self::KEY))->parse($token);
        self::assertNotNull($claims);
        self::assertSame(1000, $claims->issuedAt);
        self::assertSame(1100, $claims->expiresAt);
        self::assertSame(1010, $claims->notBefore);
        self::assertSame('~~~???', $claims->custom['ref']);
        self::assertNull((new HmacSigner(str_repeat('x', 32)))->parse($token));
    }

    /** @return iterable<string, array{string}> */
    public static function failures(): iterable
    {
        yield 'parser infrastructure' => ['parser'];
        yield 'verification infrastructure' => ['verify'];
        yield 'verification type error' => ['type'];
        yield 'invalid verification key' => ['key'];
    }

    #[DataProvider('failures')]
    public function testInfrastructureErrorsAreNotInvalidCredentialsAndDoNotLeakCause(string $stage): void
    {
        $token = self::token(1000);
        $secret = 'synthetic secret must not appear in diagnostics';
        $configuration = Configuration::forSymmetricSigner(new Sha256(), InMemory::plainText(self::KEY));
        if ($stage === 'parser') {
            $parser = $this->createMock(Parser::class);
            $parser->expects(self::once())->method('parse')->with($token)->willThrowException(new \RuntimeException($secret));
            $configuration = $configuration->withParser($parser);
        } else {
            $signer = $this->createMock(Signer::class);
            $signer->method('algorithmId')->willReturn('HS256');
            $signer->expects(self::once())->method('verify')->willThrowException(match ($stage) {
                'type' => new \TypeError($secret),
                'key' => InvalidKeyProvided::cannotBeParsed($secret),
                default => new \RuntimeException($secret),
            });
            $configuration = Configuration::forSymmetricSigner($signer, InMemory::plainText(self::KEY));
        }

        try {
            VerifiedClaimsParser::parse($configuration, $token);
            self::fail('Infrastructure failure must not become an authentication denial.');
        } catch (\RuntimeException $failure) {
            self::assertSame('JWT verification could not be completed.', $failure->getMessage());
            self::assertNull($failure->getPrevious());
            self::assertStringNotContainsString($secret, $failure->getMessage());
        }
    }

    public function testVerificationErrorTraceRedactsConfigurationAndBearer(): void
    {
        $token = self::token(1000);
        $parser = $this->createMock(Parser::class);
        $parser->expects(self::once())->method('parse')->willThrowException(new \RuntimeException('Synthetic parsing outage.'));
        $configuration = Configuration::forSymmetricSigner(new Sha256(), InMemory::plainText(self::KEY))->withParser($parser);
        $previous = ini_get('zend.exception_ignore_args');
        self::assertIsString($previous);
        if (ini_set('zend.exception_ignore_args', '0') === false) {
            self::markTestSkipped('Exception argument collection cannot be enabled.');
        }
        $caught = null;
        try {
            VerifiedClaimsParser::parse($configuration, $token);
        } catch (\RuntimeException $exception) {
            $caught = $exception;
        } finally {
            ini_set('zend.exception_ignore_args', $previous);
        }

        self::assertInstanceOf(\RuntimeException::class, $caught);
        self::assertSame('JWT verification could not be completed.', $caught->getMessage());
        self::assertNull($caught->getPrevious());
        $frames = array_values(array_filter(
            $caught->getTrace(),
            static fn(array $frame): bool => ($frame['class'] ?? null) === VerifiedClaimsParser::class
                && $frame['function'] === 'parse',
        ));
        self::assertCount(1, $frames);
        $arguments = $frames[0]['args'] ?? [];
        self::assertCount(2, $arguments);
        self::assertInstanceOf(\SensitiveParameterValue::class, $arguments[0]);
        self::assertInstanceOf(\SensitiveParameterValue::class, $arguments[1]);
        self::assertStringNotContainsString($token, $caught->getTraceAsString());
        self::assertStringNotContainsString(self::KEY, $caught->getTraceAsString());
    }

    /** @param array<string, mixed> $overrides */
    private static function token(mixed $issuedAt, array $overrides = []): string
    {
        $headers = ['alg' => 'HS256', 'typ' => 'at+jwt'];
        $claims = [
            'sub' => '018f6d5d-3f7a-7a9b-8c2f-123456789abc',
            'iss' => 'https://issuer.example', 'aud' => 'api',
            'iat' => $issuedAt, 'exp' => 1100,
            ...$overrides,
        ];
        $input = self::base64url(json_encode($headers, JSON_THROW_ON_ERROR))
            . '.' . self::base64url(json_encode($claims, JSON_THROW_ON_ERROR | JSON_PRESERVE_ZERO_FRACTION));
        return $input . '.' . self::base64url(hash_hmac('sha256', $input, self::KEY, true));
    }

    private static function base64url(string $value): string
    {
        return rtrim(strtr(base64_encode($value), '+/', '-_'), '=');
    }
}
