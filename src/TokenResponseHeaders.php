<?php

declare(strict_types=1);

namespace Componenta\Auth\Jwt;

use Componenta\Auth\Http\CredentialResponseHeaders;
use Psr\Http\Message\ResponseInterface;

final class TokenResponseHeaders
{
    private function __construct() {}

    public static function apply(
        #[\SensitiveParameter]
        ResponseInterface $response,
    ): ResponseInterface {
        return CredentialResponseHeaders::applyJson($response);
    }

    public static function applyEmpty(
        #[\SensitiveParameter]
        ResponseInterface $response,
    ): ResponseInterface {
        return CredentialResponseHeaders::applyEmpty($response);
    }
}
