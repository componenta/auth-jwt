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
            $accessToken = $this->accessTokens->issueToken($identity, $evidence);
            JsonResponseBody::write($response, [
                'access_token' => $accessToken->token,
                'refresh_token' => $refresh->id,
                'token_type' => 'Bearer',
                'expires_in' => min($this->config->accessTtl, $this->accessTokens->assertCurrent($accessToken)),
            ]);

            $response = TokenResponseHeaders::apply($response);
            $this->assertRefreshCurrent($refresh);
            $this->accessTokens->assertCurrent($accessToken);

            return $response;
        } catch (\Throwable $exception) {
            $this->refreshTokens->revoke($refresh->id);
            throw $exception;
        }
    }

    private function assertRefreshCurrent(#[\SensitiveParameter] RefreshToken $refresh): void
    {
        $context = $this->refreshTokens->findActiveContext($refresh->id);
        if (
            $context === null
            || !$context->subjectId->equals($refresh->subjectId)
            || $context->evidence->methods !== $refresh->evidence->methods
            || $context->evidence->capabilities !== $refresh->evidence->capabilities
        ) {
            throw new \RuntimeException('Refresh token is no longer current at publication.');
        }
    }
}
