<?php

declare(strict_types=1);

namespace Componenta\Auth\Jwt;

use Componenta\Auth\Http\JsonResponseBody;
use Componenta\Auth\AuthenticationEvidence;
use Componenta\Identity\IdentityInterface;
use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\ResponseInterface;

final readonly class TokenPairResponse
{
    public function __construct(
        private AccessTokenIssuer $accessTokens,
        private RefreshTokenManager $refreshTokens,
        private JwtConfig $config,
        private ResponseFactoryInterface $responses,
    ) {}

    public function create(
        IdentityInterface $identity,
        AuthenticationEvidence $evidence,
    ): ResponseInterface {
        $response = $this->responses->createResponse(200);
        $refresh = $this->refreshTokens->issue($identity->uuid, $evidence);

        try {
            $accessToken = $this->accessTokens->issue($identity, $evidence);
            JsonResponseBody::write($response, [
                'access_token' => $accessToken,
                'refresh_token' => $refresh->id,
                'token_type' => 'Bearer',
                'expires_in' => $this->config->accessTtl,
            ]);

            return TokenResponseHeaders::apply($response);
        } catch (\Throwable $exception) {
            $this->refreshTokens->revoke($refresh->id);
            throw $exception;
        }
    }
}
