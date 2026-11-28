<?php

declare(strict_types=1);

namespace Componenta\Auth\Jwt\Tests;

use Componenta\Auth\Jwt\RefreshToken;
use Componenta\Auth\Jwt\RefreshTokenGenerator;
use PHPUnit\Framework\TestCase;

final class RefreshTokenGeneratorTest extends TestCase
{
    public function testSharedGeneratorPreservesTheRefreshIdentifierContract(): void
    {
        $generator = new RefreshTokenGenerator();
        $first = $generator->generate();
        self::assertMatchesRegularExpression('/\A[a-f0-9]{64}\z/D', $first);
        self::assertTrue(RefreshToken::validIdentifier($first));
        self::assertNotSame($first, $generator->generate());
        self::assertTrue(RefreshToken::validIdentifier(str_repeat('a', 64)));

        foreach (['', str_repeat('a', 63), str_repeat('a', 65), str_repeat('A', 64),
            str_repeat('g', 64), str_repeat('0', 63) . "\n", str_repeat('0', 63) . "\0"] as $value) {
            self::assertFalse(RefreshToken::validIdentifier($value));
        }
    }
}
