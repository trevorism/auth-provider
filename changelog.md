## 5.3.1

Type-check the classes that call jjwt at compile time, so a jjwt upgrade that removes or renames a method fails the
build instead of failing at runtime. The OAuth providers' published keys are read through typed values, and new tests
prove an id token signed by a published key is accepted and one signed by another key under the same key id is
refused. No runtime change.

## 5.3.0

Start from a JDK AOT cache trained at deploy time, so a cold instance loads and links its classes from the cache instead
of the jar. C2 stays on because password hashing needs it.

## 5.2.2

`GET /user/me` answers 404 when the caller's identity has no user account (an app token passed through by another
service) instead of 500.

## 5.2.1

A token request reads the app or user record once instead of twice: the record whose credentials were just verified is
the one the token is minted from, which saves a datastore round trip per token. Deleting a user that does not exist
returns 404 instead of 500.

## 5.2.0

App tokens are issued in a fraction of the time. A generated app secret carries 192 random bits, so it is stored as a
salted SHA-512 digest, the format auth already reads, instead of a PBKDF2 hash that costs about a second of CPU per
token and queues concurrent token requests behind each other. Existing generated secrets switch on their next successful
token request. Shorter secrets issued before 3.15.0 and every user password keep PBKDF2.

## 5.1.0

Upgrade to Micronaut platform 5.2.11 with micronaut-utility-beans 3.0.1, whose security libraries now use the platform's
versions, so the compile and runtime classpaths match.
Each instance accepts up to 50 concurrent requests, up from App Engine's default of 10, so a burst of key-set fetches,
internal tokens, and lookups stays on the running instance instead of starting new ones; password checks still scale
out on CPU.

## 5.0.0

Retire the shared HS512 key (M4). Auth reads no `signingKey`, and every service it trusts tokens from verifies only against
published keys.

- Refresh tokens signed with the former shared key are refused like any other invalid refresh token. Auth stopped issuing
  them when 4.0.0 shipped, so the last one expires 2026-12-23 21:43Z, and no client redeemed one after the MCP moved to Basic
  credentials on 2026-12-22.
- Auth's own verifier is created at startup and loads its trusted keys in the background, with micronaut-utility-beans 3.0.0
  (secure-utils 8.0.0).

## 4.0.1

Serve the key set while other requests wait on downstream services. Controllers ran on the Netty event loop, so a
token request blocked the only loop thread App Engine gives auth while datastore fetched auth's key set to verify
that request. The fetch timed out after 5 seconds, datastore refused the token, and sign-in failed. Controllers now
run on the blocking executor (`thread-selection: AUTO`).

## 4.0.0

Sign every token with keys auth alone holds (M3). Services verify access tokens against auth's published key set, so
the shared HS512 key no longer mints anything.

- Access, internal and auth service tokens are RS256 JWTs signed by the Cloud KMS key `access-token`: header
  `typ: at+jwt` with the key's thumbprint as `kid`, no compression, and a random `jti`. `iat` and `exp` come from one
  instant, so access tokens live exactly 15 minutes and internal tokens exactly 2 hours.
- Refresh tokens are HS256 JWTs (`typ: rt+jwt`) whose MAC comes from the Cloud KMS key `refresh-token`. `kid` is only
  the key version number, and auth refuses any version that isn't enabled, or any MAC that isn't 32 bytes, before
  asking KMS. A new version signs only after it has been enabled for an hour, so every instance can verify it first.
  The enabled versions load at startup and in `/_ah/warmup`, refresh in the background every 5 minutes, stay in use
  for up to an hour while KMS fails, and KMS isn't retried for 30 seconds after a failure.
- Legacy HS512 refresh tokens are still redeemed while `signingKey` is configured, and each accepted one is logged.
  auth only ever issued day-long ones, so legitimate use ends a day after this release; M4 removes `signingKey`.
- auth caches its own outgoing auth service tokens per tenant until a minute before they expire, holding at most 256
  and dropping expired or soonest-expiring ones first. They carry the default audience: callers' request audiences
  no longer reach them, so a request can't force a fresh signature by naming a new audience. The released version
  signs them; PR and local versions exchange auth's app credentials with production auth through
  `POST /token/auth-service`. Before, every repository built a fresh token strategy that started its own timer thread.
- PR and local versions sign with an ephemeral key and trust it alongside production's published keys. The released
  version trusts its own published keys in-process instead of fetching its own key set over the internet.
- When KMS fails, times out or can't be reached, issuing a token or redeeming a refresh token answers 503. Before,
  network failures answered 500, and a refresh token KMS couldn't check was refused as invalid, logging the user out.

## 3.27.0

Prepare auth for RS256 issuance (M3); the tokens auth issues are unchanged.

- `POST /token/auth-service` exchanges auth's own app token for an auth service token in the requested tenant. It
  refuses every caller except the root-tenant app whose `clientId` auth itself is configured with. From M3, PR and
  local versions of auth can no longer sign tokens production trusts, so they use this route to reach datastore.
- Refresh tokens that outlive a day, or lack an issue or expiry time, are refused instead of logged. auth only ever
  issued day-long refresh tokens, so after M3 every legacy refresh token expires within a day.
- The KMS client can compute and verify MACs, with CRC32C integrity checks, for M3's KMS-signed refresh tokens.

## 3.26.2

Warn when a refresh token that outlives a day, or lacks an issue or expiry time, is redeemed or handed off. The
warning names the subject and the token's issue and expiry times, never the token. auth only issues day-long refresh
tokens, so the warnings find any minted elsewhere while they still work, ahead of refusing them.

## 3.26.1

Serve signing keys without waiting on Cloud KMS. Keys load at startup and in `/_ah/warmup`, refresh in the background
every 5 minutes, and stay in use for up to an hour while KMS fails. Concurrent loads on a cold instance share one KMS
call, and an answer with no enabled versions is cached like any other. Before this, every request that found the
5-minute cache expired reloaded from KMS on the request thread, so a burst of verifiers fetching
`/.well-known/jwks.json` waited up to 4.8 seconds and some gave up at their 5-second timeout.

## 3.26.0

Verify access tokens with the shared `TokenVerifier` (micronaut-utility-beans 2.3.0): RS256 tokens signed by a key in
auth's published key set are accepted alongside legacy HS512 tokens, which still need `signingKey`.

## 3.25.1

Stop retrying Cloud KMS for 30 seconds after a failed key load, so a KMS outage cannot turn requests to the public
`/.well-known/jwks.json` into a stream of KMS calls. URL-encode KMS page tokens and keep the interrupt flag when a KMS
call is interrupted. Pull request versions still generate one local key per instance: when a candidate runs more than
one instance, a canary token from one instance only verifies against the key set that same instance serves.

## 3.25.0

Publish RS256 verification keys at `GET /.well-known/jwks.json`, read from the Cloud KMS key `trevorism-keys/token-signing/access-token`
when running as the `token-signer` service account. Pull request versions and local runs publish an ephemeral key that
production never trusts. Add `POST /token/canary` for admins: a 15 minute RS256 system token for checking that services
accept the new format. Run as the `token-signer` service account; pull request versions still run as the default App Engine
account. Access, internal and refresh tokens are still HS512.

## 3.24.0

Let a user read only their own account through `GET /user/{id}`; admins, apps and tenant admins can still read any
account they can list. Accept only numeric ids on `GET /user/{id}`, `GET /app/{id}` and `DELETE /app/{id}`.

## 3.23.0

Refuse an app's token when removing an app, as registering an app and rotating its secret already do. Platform admins
and tenant admins still remove apps; a tenant admin can remove any app in their tenant.

## 3.22.0

Require a platform admin to activate, deactivate, delete or change the permissions of an account outside any tenant.
Apps and tenant admins still manage the accounts in their own tenants.

## 3.21.0

Give an internal token the permissions of the app that requested it; an app with no permissions set still gets an
unrestricted internal token. Point password reset emails at the Trevorism change-password page whatever `audience` the
request carries.

## 3.20.0

Mark the token auth uses for its own datastore calls with a dedicated `auth` entity type, so the datastore can tell
auth apart from other system callers.

## 3.19.0

Issue a token only for a user or app record that belongs to the tenant it was looked up in, and redeem a refresh token
only for the account it was issued to. Records looked up outside any tenant are unchanged.

## 3.18.0

Write new password and secret hashes with PBKDF2-SHA512 (210,000 iterations), and upgrade a legacy SHA-512 hash the next
time its owner signs in successfully.

## 3.17.0

Read and write user and app records with auth's own token for the caller's tenant instead of passing the caller's
token through, ahead of the datastore restricting those kinds to platform callers. Namespaces are unchanged.

## 3.16.0

Require a platform caller (admin, system app or internal token) to reset a password, and keep a caller with a tenant
to resets in its own tenant. The login service resets passwords after the owner follows the emailed link.

## 3.15.0

Verify PBKDF2-SHA512 password hashes alongside the existing SHA-512 ones, compare hashes in constant time, and generate
app secrets and temporary passwords as 192-bit random strings. New hashes are still written in the existing format.

## 3.14.0

A Google or Microsoft sign-in now reaches only an existing active account whose email matches it, and receives that
account's own token. Google sign-ins must carry a verified email. A sign-in with no matching account is refused.

## 3.13.0

Keep internal tokens inside the caller's tenant: an app in a tenant gets internal tokens only for that tenant, and a
request naming another tenant is refused. Callers outside any tenant may still name any tenant.

## 3.12.0

Honor autoRegister and permissions on a tenant registration only from a caller who could activate users in that
tenant; anyone else's registration is stored inactive without permissions. Refuse registrations for tenants that
don't exist.

## 3.11.0

Stop robots from registering with crazy emails.

## 3.10.0

Gate handoff redirects on an explicit list of tenant domains, purge expired
handoff codes, and require a token to query the redirect allowlist.

## 3.9.0

Add one-time handoff codes so UI apps on any host can receive a login.

## 3.8.1

Make a few improvements to email handling.

## 3.8.0

Update change password to handle tenants also.

## 3.7.0

Move to versioning plugin and add user permission modification endpoints. Update dependencies.

## 3.6.0

Use new ci/cd pipeline and update dependencies.

## 3.5.0

Fix bug with emailing users in other tenants with different domains.

## 3.4.0

Send domain with activation email.

## 3.3.0

Allow for redeeming of issued refresh tokens.

## 3.2.0

Upgrade to Micronaut 5.0.0, Java 25, Gradle 9.5.1, and updated dependencies.

## 3.1.2

Update internal dependency.

## 3.1.1

Add an endpoint to retrieve oauth2 token claims.

## 3.1.0

Add support for oauth2 token exchange with Google as a provider. Changed the oauth2 API endpoints to use trevorism standard json format.
Optimized injection of http clients. 

## 3.0.0

Introduced an oauth2 based token. Users may now exchange a valid oauth2 token for a Trevorism token. Microsoft is the first provider.  

Also updated dependencies, micronaut, gradle, and java versions.

## 2.8.0

Update dependencies and fix always on for this API.

## 2.7.0

Attempting always on for this API.

## 2.6.1

Update dependencies

## 2.6.0

Add permissions to user object and pass that into the tokens.

## 2.5.1

Remove deprecated jjwt functions.

## 2.5.0

Now using the most up to date micronaut and jjwt library

## 2.4.0

Updated dependencies to use deploy and unit test events.

## 2.3.0

Updated dependencies

## 2.2.0

Major refactor. Multi tenancy now works for all user and app functions. The app no longer needs a rotating/expiring internal token for emailing.

## 2.1.0

Several bug fixes to support multi tenancy.

## 2.0.0

Support multi tenancy for users and apps. Allow for auto-registration of users in other tenants. Upgrade micronaut version.

## 1.5.0

Added better error handling and added a /user/me endpoint. Upgraded to micronaut 4.

## 1.4.1

Add additional validation checks on internal tokens

## 1.4.0

Allow creation of internal tokens

## 1.3.0

Add `tenant_admin` role and update dependencies. Utilize micronaut beans for the datastore client.

## 1.2.0

Enable multi-tenancy by adding a tenant to users. The tenant is encoded within the JWT. 

## 1.1.0

Enforce HTTPS only and improve test coverage

## 1.0.0

Update to Micronaut and Java 17

## 0.9.2

Fixed bug with refresh tokens

## 0.9.1

Use improved datastore client

## 0.9.0

Move to github actions. Lazy load properties. Remove eventhub-client in favor of a reactions-client.

## 0.8.1

Updated dependencies

## 0.8.0

Optimized the getIdentity methods by using a filter instead of retrieving all

## 0.7.0

Provides utilities for users and tokens on Trevorism
