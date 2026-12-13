<?php

declare(strict_types=1);

namespace Componenta\Auth\Jwt;

use Componenta\Auth\Http\JsonResponseBody;
use Componenta\Identity\IdentityInterface;
use Psr\Http\Message\ResponseInterface;

/** @internal Publishes an admitted pair. The caller owns revocation on failure. */
final readonly class TokenPairPublisher
{
    public function __construct(
        private AccessTokenIssuer $accessTokens,
        private RefreshTokenManager $refreshTokens,
        private JwtConfig $config,
    ) {}

    public function publish(
        #[\SensitiveParameter]
        ResponseInterface $response,
        #[\SensitiveParameter]
        IdentityInterface $identity,
        #[\SensitiveParameter]
        RefreshToken $refresh,
    ): ResponseInterface {
        $accessToken = $this->accessTokens->issueToken($identity, $refresh->evidence);
        JsonResponseBody::write($response, [
            'access_token' => $accessToken->token,
            'refresh_token' => $refresh->id,
            'token_type' => 'Bearer',
            'expires_in' => min($this->config->accessTtl, $this->accessTokens->assertCurrent($accessToken)),
        ]);

        $response = TokenResponseHeaders::apply($response);

        // A late failure must discard the response, whose body already contains both tokens.
        if (!$this->refreshTokens->isGrantCurrent($refresh)) {
            throw new \RuntimeException('Refresh token is no longer current at publication.');
        }
        $this->accessTokens->assertCurrent($accessToken);

        return $response;
    }
}
