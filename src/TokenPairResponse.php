<?php

declare(strict_types=1);

namespace Componenta\Auth\Jwt;

use Componenta\Auth\AuthenticationEvidence;
use Componenta\Identity\IdentityInterface;
use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\ResponseInterface;

final readonly class TokenPairResponse
{
    private TokenPairPublisher $publisher;

    public function __construct(
        AccessTokenIssuer $accessTokens,
        private RefreshTokenManager $refreshTokens,
        JwtConfig $config,
        private ResponseFactoryInterface $responses,
    ) {
        $this->publisher = new TokenPairPublisher($accessTokens, $refreshTokens, $config);
    }

    public function create(
        IdentityInterface $identity,
        AuthenticationEvidence $evidence,
    ): ResponseInterface {
        $response = $this->responses->createResponse(200);
        $refresh = $this->refreshTokens->issue($identity->uuid, $evidence);

        try {
            return $this->publisher->publish($response, $identity, $refresh);
        } catch (\Throwable $exception) {
            $this->refreshTokens->revokeUnpublished($refresh);
            throw $exception;
        }
    }
}
