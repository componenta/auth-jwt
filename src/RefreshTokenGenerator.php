<?php

declare(strict_types=1);

namespace Componenta\Auth\Jwt;

use Componenta\Stdlib\RandomToken;

final class RefreshTokenGenerator
{
    public function generate(): string
    {
        return RandomToken::generateHex(32);
    }
}
