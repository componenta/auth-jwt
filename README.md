# Componenta Auth JWT

JWT access tokens with rotating opaque refresh-token families for Componenta
Auth 5.

Version 3 requires `componenta/auth ^5.0`, `componenta/auth-http ^2.2`,
`componenta/identity ^1.3` and `componenta/clock ^2.1`.

JWTs preserve the AuthenticationEvidence that established the token.
Refresh families persist the same bounded evidence snapshot, so refresh cannot
silently raise authentication assurance.

Refresh-token reuse compromises and revokes the complete family.

`Claims` owns its top-level custom-claim map, including directly referenced
input entries. Custom claim names may be numeric strings; their PHP array-key
representation is preserved across signing and parsing. Nested values are
borrowed, so keep nested objects and references unchanged until signing.

Refresh grants have two independent lifetimes: an inactivity-style per-token
TTL and an absolute family TTL. Rotation may shorten a successor to the family
deadline but never extends that deadline. This bounds how long an old
AuthenticationEvidence snapshot can be propagated without fresh authentication.

## JWT header validation

The built-in HMAC and RSA signers support no critical JOSE extensions. They
reject any token containing a `crit` header, including malformed or empty
values, as required when those extensions cannot be processed. Unknown
noncritical extension headers remain permitted. See
[RFC 7515, section 4.1.11](https://www.rfc-editor.org/rfc/rfc7515.html#section-4.1.11).

## Required admission checks

`RefreshHandler` requires one `AuthenticationGuardInterface $guard` as its
last constructor argument. Inject the same
account-admission policy used for session issuance and other login mechanisms.
There is no default allow implementation; compose multiple checks in the
application's guard when necessary.

All fallible work after a successful refresh rotation, including the second
identity/guard check, is within the compensation scope. On exception, the
unpublished successor is revoked. Revocation-store failure must be treated as
an infrastructure error; it is not successful revocation. This does not change
the lifetime/revocation semantics of already issued stateless access tokens.

HMAC and RSA signer debug output includes the algorithm and a redaction marker;
it does not traverse the internal signing configuration or expose key material.

JSON response bodies use the shared `Componenta\Auth\Http\JsonResponseBody`.
Encoding and stream failures abort publication with sanitized exceptions;
credential lifecycle and compensation remain owned by the mechanism.

After a successful refresh rotation, the handler owns the unpublished successor
until the complete successful response is prepared. Every denied or exceptional
exit attempts revocation exactly once, including failures preparing the denial
response. A revocation failure propagates and prevents a successful response;
this does not guarantee durable revocation while the store is unavailable.

### Refresh token storage contract

`RefreshTokenStoreInterface::findActiveContext()` and `rotateAtomically()`
receive the issuer's PSR-20 clock, not a timestamp captured before database I/O.
A lookup rechecks expiry after the authoritative reads. Rotation checks again
after the family lock and after transaction completion. A late claim does not
return a usable successor; a successor already committed is revoked with its
family. Previously consumed credentials are never restored. A storage or
compensation failure propagates instead of being reported as successful
authentication. Store and manager use the same exact 32-byte lowercase hex
identifier format.

The clock argument replaces the former integer snapshot in the upcoming
major release. Custom storage implementations must honor the same deadline
contract.

On refresh, access-token signing occurs after rotation and final account
admission. A long storage wait or guard must not consume the access token's
advertised lifetime before signing. Signing failures at that stage compensate
the unpublished refresh successor, just like JSON and header failures.

Initial token-pair issuance also checks refresh expiry after storage completes
and signs the access token only after that check. If the stored refresh grant
expires or the completion clock fails, it is revoked and the operation throws.
The response factory is still called before credential persistence.

The refresh manager independently validates the result of a successful store
rotation before returning its successor. A contract violation or failed
completion clock revokes the generated successor identifier, not an unrelated
identifier returned by the store. A successor already expired at manager
completion is revoked and reported as expired. A storage compensation failure
propagates; no success is returned.

Access-token authentication rechecks expiration after resolving the identity,
using the same configured clock skew and never moving the expiry check back
before the initial observation within that operation.

AccessTokenIssuer::issue() retains its string return type; issueToken() returns
an IssuedAccessToken containing the signed bearer and its exact issuance and
expiration times. Signing must finish before expiration. Token-pair responses
calculate expires_in from the remaining access-token lifetime when staging the
JSON body, then check the refresh context and access deadline after preparing
response headers. A late failure discards the staged response and compensates
the unpublished refresh family. This is not atomic with network emission.

Both response paths use RefreshTokenManager::isGrantCurrent() to verify the
bearer's stored subject and evidence, as well as its expiration and active state.

Unpublished refresh grants returned by the manager retain the known positive
Unix time at which their issuance or rotation started. This metadata is not
persisted and is optional for store-level token objects. Response compensation
uses revokeUnpublished(): normal revocation uses the current injected clock;
if the clock fails, the known issuance time is a conservative fallback marker,
not a precise failure timestamp. Storage errors still propagate. The explicit
logout/revoke operation retains its existing clock dependency.

### JWT verification failures

The built-in signers require `iat`, `exp` and optional `nbf` as JSON integers
in Unix seconds, matching the issuer and the `Claims` API. This profile is
stricter than [RFC 7519 NumericDate](https://www.rfc-editor.org/rfc/rfc7519.html#section-2),
which also permits fractions. Numeric strings and floating-point values are
rejected instead of silently shifting a signed time boundary. External issuers
must send integer seconds.

HMAC and RSA use the same verification boundary. Invalid encoding, unsupported
headers, malformed NumericDate types, invalid signature, and invalid claims
return null. Expected parser TypeError is handled only during token decoding,
for compatibility with Lcobucci JWT 5.x. Unexpected parsing or cryptographic
infrastructure failures propagate as a sanitized RuntimeException without a
chained exception containing secret-bearing diagnostic details. The JWT
strategy must not convert that error to an ordinary authentication denial.
