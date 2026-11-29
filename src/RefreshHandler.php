<?php

declare(strict_types=1);

namespace Componenta\Auth\Jwt;

use Componenta\Auth\Http\JsonResponseBody;
use Componenta\Auth\AuthenticationGuardInterface;
use Componenta\Auth\DeniedReasonInterface;
use Componenta\Auth\Http\DeniedResponseFactoryInterface;
use Componenta\Auth\IdentityProviderInterface;
use Componenta\Auth\Jwt\Denied\InvalidRefreshToken;
use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;

final readonly class RefreshHandler implements RequestHandlerInterface
{
    public function __construct(
        private RefreshTokenManager $refreshTokens,
        private IdentityProviderInterface $identities,
        private AccessTokenIssuer $accessTokens,
        private JwtConfig $config,
        private DeniedResponseFactoryInterface $deniedResponses,
        private ResponseFactoryInterface $responses,
        private AuthenticationGuardInterface $guard,
    ) {}

    #[\Override]
    public function handle(
        #[\SensitiveParameter]
        ServerRequestInterface $request,
    ): ResponseInterface {
        $body = $request->getParsedBody();
        $tokenId = is_array($body) ? ($body['refresh_token'] ?? null) : null;

        if (
            !is_string($tokenId)
            || !RefreshToken::validIdentifier($tokenId)
        ) {
            return $this->invalid();
        }

        $context = $this->refreshTokens->findActiveContext($tokenId);

        if ($context === null) {
            $result = $this->refreshTokens->rotate($tokenId);

            if ($result instanceof DeniedReasonInterface) {
                return TokenResponseHeaders::apply(
                    $this->deniedResponses->create($result),
                );
            }

            $this->refreshTokens->revoke($result->id);

            return $this->invalid();
        }

        $identity = $this->identities->findByUuid($context->subjectId);

        if (
            $identity === null
            || !$identity->uuid->equals($context->subjectId)
        ) {
            $this->refreshTokens->revoke($tokenId);

            return $this->invalid();
        }

        $denial = $this->guard->check($identity, $context->evidence);

        if ($denial !== null) {
            $this->refreshTokens->revoke($tokenId);

            return TokenResponseHeaders::apply(
                $this->deniedResponses->create($denial),
            );
        }

        $response = $this->responses->createResponse(200);
        $rotated = $this->refreshTokens->rotate($tokenId);

        if ($rotated instanceof DeniedReasonInterface) {
            return TokenResponseHeaders::apply(
                $this->deniedResponses->create($rotated),
            );
        }

        // Every operation after rotation belongs to the compensation scope,
        // including identity/guard checks and denial-response construction.
        $published = false;
        try {
            if (
                !$rotated->subjectId->equals($context->subjectId)
                || $rotated->evidence->methods !== $context->evidence->methods
                || $rotated->evidence->capabilities
                    !== $context->evidence->capabilities
            ) {
                return $this->invalid();
            }

            $currentIdentity = $this->identities->findByUuid(
                $rotated->subjectId,
            );

            if (
                $currentIdentity === null
                || !$currentIdentity->uuid->equals($rotated->subjectId)
            ) {
                return $this->invalid();
            }

            $denial = $this->guard->check($currentIdentity, $rotated->evidence);

            if ($denial !== null) {
                return TokenResponseHeaders::apply(
                    $this->deniedResponses->create($denial),
                );
            }

            // Admission itself may have waited past the successor's deadline,
            // or another request may have revoked the family in the meantime.
            if ($this->refreshTokens->findActiveContext($rotated->id) === null) {
                return $this->invalid();
            }

            // Sign after rotation and final admission so waiting for storage or
            // a guard cannot consume the access token's advertised lifetime.
            $accessToken = $this->accessTokens->issueToken($currentIdentity, $rotated->evidence);

            JsonResponseBody::write($response, [
                'access_token' => $accessToken->token,
                'refresh_token' => $rotated->id,
                'token_type' => 'Bearer',
                'expires_in' => min($this->config->accessTtl, $this->accessTokens->assertCurrent($accessToken)),
            ]);

            $response = TokenResponseHeaders::apply($response);

            // The staged response must be discarded on a late failure.
            // Do not return a denial that might reuse its mutable body stream.
            $latest = $this->refreshTokens->findActiveContext($rotated->id);
            if (
                $latest === null
                || !$latest->subjectId->equals($rotated->subjectId)
                || $latest->evidence->methods !== $rotated->evidence->methods
                || $latest->evidence->capabilities !== $rotated->evidence->capabilities
            ) {
                throw new \RuntimeException('Refresh token is no longer current at publication.');
            }
            $this->accessTokens->assertCurrent($accessToken);
            $published = true;

            return $response;
        } finally {
            if (!$published) {
                $this->refreshTokens->revoke($rotated->id);
            }
        }
    }

    private function invalid(): ResponseInterface
    {
        return TokenResponseHeaders::apply(
            $this->deniedResponses->create(new InvalidRefreshToken()),
        );
    }
}
