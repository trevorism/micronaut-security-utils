## 4.0.2

A token that arrives before a new instance has loaded auth's published key set waits up to 5 seconds for the load,
without blocking the event loop, instead of being refused after 1 second. Cold instances under load used to answer 401
to their first callers (8 times across project, memory and mcp on 2026-12-23 and 12-24). A token refused because the key
set never loaded is logged as a warning that says so.

## 4.0.1

Align with Micronaut platform 5.2.11 and secure-utils 8.0.1: micronaut-security 5.4.4 and reactor-core 3.8.7, the
platform's versions, instead of 5.5.4 and 3.8.10. Services on the platform now compile and run against the same
versions, so IntelliJ no longer puts two copies of a Micronaut module on the run classpath. logback-classic is now
test-only, so each service uses its own logging backend. The authentication test signs with a generated key instead of
a checked-in one. Built with Gradle 9.9.4.

## 4.0.0

Trust only auth's published key set, with secure-utils 8.0.0. Breaking: tokens signed with the former shared HS512 key, and
tokens without a role, are refused. `SecurityConstants.Config.SIGNING_KEY` and the legacy warning are removed.

The `TokenVerifier` bean is created at startup (`@Context`), so the key set loads in the background before the first request,
and requests never wait on a key fetch while usable keys are held.

## 3.4.0

Verify tokens with secure-utils 7.2.0 `TokenVerifier`. RS256 tokens whose `kid` is in auth's published key set
(`/.well-known/jwks.json`, overridable with the `jwksUrl` property) are accepted under strict header and claim checks.
Tokens without a `kid` signed HS512 are still accepted while `signingKey` is configured; when it is missing, those tokens are
refused and a warning is logged once when the verifier is created, instead of on every request. `SigningKeyException` is
removed.

## 3.3.0

Upgrade to Gradle 9.9.4, Micronaut 5.2.30, Micronaut Security 5.5.4, Reactor 3.8.10 and Logback 1.6.10. Micronaut stays on 5.2: 5.3 ignores X-Forwarded-Proto by default, which loops the HTTPS redirect on App Engine.

A token that carries a tenant claim, whether a tenant app's `system` token or an internal token minted for a tenant, now
fails routes that require `system` or `admin` unless the route sets `@Secure(allowTenant = true)`. Tokens without a
tenant claim, and routes that require `user` or `tenant_admin`, behave as before.

## 3.2.1

Log rejected client tokens (malformed, expired, bad signature) at debug without a stack trace.

## 3.2.0

Update secure utils to 7.0.0.

## 3.1.0

Update dependencies and improve logging for failed authentication attempts.

## 3.0.0

Migrate to micronaut 5. Updated log messages in failure scenarios.

## 2.5.0

Move to java 25.

## 2.3.1

Move to java 21.

## 2.3.0

Update dependencies to remove security vulnerabilities.

## 2.2.0

Create an empty authentication object when no tokens are supplied.

## 2.1.0

Bug fix. If a permission is not supplied, allow authentication

## 2.0.0

Upgrade to secure utils 6.0.0, which adds permission support for (c)reate, (r)ead, (u)pdate, (d)elete, and (e)xecute.

## 1.2.0

Removed the concept of adding correlation Ids to every request. This was causing bugs where the body of the request was being read multiple times.

## 1.1.0

Instead of throwing an exception, log when authentication fails, and allow requests to be processed with no authentication.
This is required for unauthenticated endpoints.

## 1.0.0

Micronaut 4 upgrade