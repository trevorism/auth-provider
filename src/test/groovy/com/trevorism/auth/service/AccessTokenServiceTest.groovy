package com.trevorism.auth.service

import com.trevorism.auth.errors.AuthException
import com.trevorism.auth.model.App
import com.trevorism.auth.model.Identity
import com.trevorism.auth.model.SupportedOauth2Provider
import com.trevorism.auth.model.TokenRequest
import com.trevorism.auth.model.User
import com.trevorism.auth.signing.LocalRefreshTokenMac
import com.trevorism.auth.signing.LocalTokenSigner
import com.trevorism.auth.signing.RefreshJws
import com.trevorism.auth.signing.RefreshTokenMac
import com.trevorism.auth.signing.RsaJws
import com.trevorism.auth.signing.SigningException
import com.trevorism.PropertiesProvider
import com.google.gson.Gson
import com.trevorism.secure.Roles
import io.jsonwebtoken.Claims
import io.jsonwebtoken.Jws
import io.jsonwebtoken.Jwts
import io.micronaut.security.authentication.Authentication
import org.junit.jupiter.api.Test

import java.nio.charset.StandardCharsets
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.temporal.ChronoUnit

import static org.junit.jupiter.api.Assertions.assertThrows

class AccessTokenServiceTest {

    static final LocalTokenSigner SIGNER = new LocalTokenSigner()
    static final LocalRefreshTokenMac REFRESH_MAC = new LocalRefreshTokenMac()

    static AccessTokenService signingService() {
        AccessTokenService accessTokenService = new AccessTokenService()
        accessTokenService.accessTokenMinter = new AccessTokenMinter(tokenSigner: SIGNER)
        accessTokenService.refreshTokenMac = REFRESH_MAC
        accessTokenService.propertiesProvider = [getProperty: { String key -> null }] as PropertiesProvider
        return accessTokenService
    }

    @Test
    void testIssueToken() {
        TokenService accessTokenService = signingService()
        String token = accessTokenService.issueToken(new User(username: "testUsername"), "testAudience")

        assert token
        assertTokenDecodes(token)
    }

    @Test
    void testIssueTokenNullUserAudienceStillWorks() {
        TokenService accessTokenService = signingService()
        String token = accessTokenService.issueToken(new User(), "")

        assert token
    }

    @Test
    void testAuthServiceTokenIsMarkedAsTheAuthService() {
        AccessTokenService accessTokenService = signingService()

        Claims claims = parseClaims(accessTokenService.accessTokenMinter.authServiceToken(new App(id: "5734899076038656", clientId: "authClientId", tenantGuid: "tenant1"), null))

        assert claims.get("entityType") == AccessTokenMinter.AUTH_SERVICE_ENTITY_TYPE
        assert claims.get("role") == Roles.SYSTEM
        assert claims.get("dbId") == "5734899076038656"
        assert claims.get("tenant") == "tenant1"
        assert claims.getSubject() == "authClientId"
    }

    @Test
    void testAppTokensAreNeverMarkedAsTheAuthService() {
        AccessTokenService accessTokenService = signingService()

        Claims claims = parseClaims(accessTokenService.issueToken(new App(id: "5734899076038656", clientId: "authClientId"), null))

        assert claims.get("entityType") == TokenRequest.APP_TYPE
    }

    @Test
    void testInternalTokensAreNeverMarkedAsTheAuthService() {
        AccessTokenService accessTokenService = signingService()

        Claims claims = parseClaims(accessTokenService.issueInternalToken(new App(id: "5734899076038656", clientId: "authClientId"), null, "tenant1"))

        assert claims.get("entityType") == TokenRequest.APP_TYPE
    }

    @Test
    void testInternalTokenCarriesTheCallersPermissions() {
        AccessTokenService accessTokenService = signingService()

        Claims claims = parseClaims(accessTokenService.issueInternalToken(new App(id: "app1", clientId: "client1", permissions: "R"), null, "tenant1"))

        assert claims.get("permissions") == "R"
    }

    @Test
    void testInternalTokenKeepsAnEmptyPermissionSet() {
        AccessTokenService accessTokenService = signingService()

        Claims claims = parseClaims(accessTokenService.issueInternalToken(new App(id: "app1", clientId: "client1", permissions: ""), null, null))

        assert claims.get("permissions") == ""
    }

    @Test
    void testInternalTokenForAnUnrestrictedCallerHasNoPermissionsClaim() {
        AccessTokenService accessTokenService = signingService()

        Claims claims = parseClaims(accessTokenService.issueInternalToken(new App(id: "app1", clientId: "client1"), null, null))

        assert !claims.containsKey("permissions")
    }

    @Test
    void testIssueRefreshToken() {
        TokenService accessTokenService = signingService()

        String token = accessTokenService.issueRefreshToken(new User(), null)
        assert token
    }

    @Test
    void testRefreshTokenAudienceIsPinned() {
        AccessTokenService accessTokenService = signingService()

        String token = accessTokenService.issueRefreshToken(new User(username: "testUsername"), "service.trevorism.com")

        Claims claims = refreshClaims(token)
        assert (claims.get("aud") as HashSet).contains(AccessTokenService.REFRESH_AUDIENCE)
        assert !(claims.get("aud") as HashSet).contains("service.trevorism.com")
        assert claims.get("targetAudience") == "service.trevorism.com"
        assert claims.get("entityType") == TokenRequest.REFRESH_TYPE
    }

    @Test
    void testRedeemRefreshTokenPreservesTargetAudience() {
        AccessTokenService accessTokenService = signingService()
        accessTokenService.tenantUserService = [getIdentity: {TokenRequest req -> new User(username: "testUsername", active: true) }] as TenantUserService

        String refreshToken = accessTokenService.issueRefreshToken(new User(username: "testUsername"), "service.trevorism.com")
        String accessToken = accessTokenService.redeemRefreshToken(refreshToken)

        Claims claims = parseClaims(accessToken)
        assert (claims.get("aud") as HashSet).contains("service.trevorism.com")
        assert claims.get("entityType") == TokenRequest.USER_TYPE
        assert claims.get("role")
    }

    @Test
    void testRedeemRejectsNonRefreshToken() {
        AccessTokenService accessTokenService = signingService()

        String accessToken = accessTokenService.issueToken(new User(username: "testUsername"), "service.trevorism.com")
        assertThrows(AuthException, () -> accessTokenService.redeemRefreshToken(accessToken))
    }

    @Test
    void testRedeemThrowsWhenCredentialsChangedAfterTheTokenWasIssued() {
        AccessTokenService accessTokenService = signingService()
        Date changedLater = Date.from(Instant.now().plusSeconds(60))
        accessTokenService.tenantUserService = [getIdentity: { TokenRequest req ->
            new User(username: "testUsername", active: true, credentialsChangedAt: changedLater)
        }] as TenantUserService

        String refreshToken = accessTokenService.issueRefreshToken(new User(username: "testUsername"), null)
        assertThrows(AuthException, () -> accessTokenService.redeemRefreshToken(refreshToken))
    }

    @Test
    void testRedeemAllowsTokensIssuedAfterTheLastCredentialChange() {
        AccessTokenService accessTokenService = signingService()
        Date changedEarlier = Date.from(Instant.now().minusSeconds(3600))
        accessTokenService.tenantUserService = [getIdentity: { TokenRequest req ->
            new User(username: "testUsername", active: true, credentialsChangedAt: changedEarlier)
        }] as TenantUserService

        String refreshToken = accessTokenService.issueRefreshToken(new User(username: "testUsername"), null)
        assert accessTokenService.redeemRefreshToken(refreshToken)
    }

    @Test
    void testRedeemThrowsWhenIdentityExpired() {
        AccessTokenService accessTokenService = signingService()
        Date alreadyExpired = Date.from(Instant.now().minusSeconds(60))
        accessTokenService.tenantUserService = [getIdentity: { TokenRequest req ->
            new User(username: "testUsername", active: true, dateExpired: alreadyExpired)
        }] as TenantUserService

        String refreshToken = accessTokenService.issueRefreshToken(new User(username: "testUsername"), null)
        assertThrows(AuthException, () -> accessTokenService.redeemRefreshToken(refreshToken))
    }

    @Test
    void testRedeemThrowsWhenIdentityInactive() {
        AccessTokenService accessTokenService = signingService()
        accessTokenService.tenantUserService = [getIdentity: {TokenRequest req -> new User(username: "testUsername", active: false) }] as TenantUserService

        String refreshToken = accessTokenService.issueRefreshToken(new User(username: "testUsername"), null)
        assertThrows(AuthException, () -> accessTokenService.redeemRefreshToken(refreshToken))
    }

    @Test
    void testRedeemThrowsWhenIdentityNotFound() {
        AccessTokenService accessTokenService = signingService()
        accessTokenService.tenantUserService = [getIdentity: {TokenRequest req -> null }] as TenantUserService

        String refreshToken = accessTokenService.issueRefreshToken(new User(username: "testUsername"), null)
        assertThrows(AuthException, () -> accessTokenService.redeemRefreshToken(refreshToken))
    }

    @Test
    void testRedeemRejectsTamperedToken() {
        AccessTokenService accessTokenService = signingService()

        assertThrows(AuthException, () -> accessTokenService.redeemRefreshToken("not.a.validtoken"))
    }

    @Test
    void testRedeemIssuesTokenForTheSameAccountInItsTenant() {
        Map lookup = [:]
        AccessTokenService accessTokenService = redeemingServiceFor(new User(id: "1", username: "alice", active: true, tenantGuid: "t1"), lookup)

        String refreshToken = accessTokenService.issueRefreshToken(new User(id: "1", username: "alice", tenantGuid: "t1"), null)
        Claims claims = parseClaims(accessTokenService.redeemRefreshToken(refreshToken))

        assert claims.get("tenant") == "t1"
        assert lookup.tenantGuid == "t1"
    }

    @Test
    void testRedeemRefusesWhenTheUsernameNowResolvesToAnotherAccount() {
        AccessTokenService accessTokenService = redeemingServiceFor(new User(id: "2", username: "alice", active: true, tenantGuid: "t1"))

        String refreshToken = accessTokenService.issueRefreshToken(new User(id: "1", username: "alice", tenantGuid: "t1"), null)
        assertThrows(AuthException, () -> accessTokenService.redeemRefreshToken(refreshToken))
    }

    @Test
    void testRedeemRefusesAnAccountClaimingAnotherTenant() {
        AccessTokenService accessTokenService = redeemingServiceFor(new User(id: "1", username: "alice", active: true, tenantGuid: "t2"))

        String refreshToken = accessTokenService.issueRefreshToken(new User(id: "1", username: "alice", tenantGuid: "t1"), null)
        assertThrows(AuthException, () -> accessTokenService.redeemRefreshToken(refreshToken))
    }

    @Test
    void testValidateRefreshTokenReturnsClaims() {
        AccessTokenService accessTokenService = signingService()

        String refreshToken = accessTokenService.issueRefreshToken(new User(username: "testUsername", tenantGuid: "tenant-1"), null)
        Claims claims = accessTokenService.validateRefreshToken(refreshToken)

        assert claims.subject == "testUsername"
        assert claims.get("tenant") == "tenant-1"
        assert claims.get("entityType") == TokenRequest.REFRESH_TYPE
    }

    @Test
    void testValidateRefreshTokenDoesNotLeakParserMessage() {
        AccessTokenService accessTokenService = signingService()

        AuthException exception = assertThrows(AuthException, () -> accessTokenService.validateRefreshToken("not.a.validtoken"))
        assert exception.message == "Invalid or expired refresh token"
        assertThrows(AuthException, () -> accessTokenService.validateRefreshToken(null))
    }

    @Test
    void testRefreshTokenIssuedByAuthDoesNotOutliveTheRefreshLifetime() {
        AccessTokenService accessTokenService = signingService()

        String refreshToken = accessTokenService.issueRefreshToken(new User(username: "testUsername"), null)

        assert !AccessTokenService.outlivesRefreshLifetime(refreshClaims(refreshToken))
    }

    @Test
    void testRefreshLifetimeToleratesSecondTruncation() {
        Instant issuedAt = Instant.now()
        assert !AccessTokenService.outlivesRefreshLifetime(lifetimeClaims(issuedAt, issuedAt.plusSeconds(AccessTokenService.ONE_DAY_IN_SECONDS + 1)))
    }

    @Test
    void testRefreshTokenLivingLongerThanADayOutlivesTheRefreshLifetime() {
        Instant issuedAt = Instant.now()
        assert AccessTokenService.outlivesRefreshLifetime(lifetimeClaims(issuedAt, issuedAt.plus(25, ChronoUnit.HOURS)))
        assert AccessTokenService.outlivesRefreshLifetime(lifetimeClaims(issuedAt, issuedAt.plus(365, ChronoUnit.DAYS)))
    }

    @Test
    void testRefreshTokenWithoutIssueOrExpiryTimeOutlivesTheRefreshLifetime() {
        Instant now = Instant.now()
        assert AccessTokenService.outlivesRefreshLifetime(lifetimeClaims(null, now.plus(1, ChronoUnit.HOURS)))
        assert AccessTokenService.outlivesRefreshLifetime(lifetimeClaims(now, null))
    }

    @Test
    void testValidateRefreshTokenRefusesALongLivedToken() {
        AccessTokenService accessTokenService = signingService()
        long issuedAt = Instant.now().epochSecond
        String refreshToken = RefreshJws.compact(refreshClaims("agent", issuedAt, issuedAt + Duration.ofDays(365).seconds), REFRESH_MAC)

        AuthException exception = assertThrows(AuthException, () -> accessTokenService.validateRefreshToken(refreshToken))
        assert exception.message == "Invalid refresh token"
    }

    @Test
    void testRedeemRefusesALongLivedRefreshToken() {
        AccessTokenService accessTokenService = signingService()
        accessTokenService.tenantUserService = [getIdentity: { TokenRequest req -> new User(username: "agent", active: true) }] as TenantUserService
        String refreshToken = RefreshJws.compact(refreshClaims("agent", Instant.now().epochSecond, null), REFRESH_MAC)

        assertThrows(AuthException, () -> accessTokenService.redeemRefreshToken(refreshToken))
    }

    @Test
    void testOwnAppExchangesForAnAuthServiceTokenInTheRequestedTenant() {
        AccessTokenService accessTokenService = exchangingService()

        String token = accessTokenService.exchangeForAuthServiceToken(caller("authClientId", [type: TokenRequest.APP_TYPE, id: "5734899076038656"]), "tenant-1", "datastore.trevorism.com")

        Claims claims = parseClaims(token)
        assert claims.get("entityType") == AccessTokenMinter.AUTH_SERVICE_ENTITY_TYPE
        assert claims.get("role") == Roles.SYSTEM
        assert claims.get("dbId") == "5734899076038656"
        assert claims.get("tenant") == "tenant-1"
        assert claims.subject == "authClientId"
        assert (claims.get("aud") as HashSet).contains("datastore.trevorism.com")
    }

    @Test
    void testOwnAppExchangeWithoutTenantStaysOutsideTenants() {
        AccessTokenService accessTokenService = exchangingService()

        Claims claims = parseClaims(accessTokenService.exchangeForAuthServiceToken(caller("authClientId", [type: TokenRequest.APP_TYPE, id: "5734899076038656"]), null, null))

        assert !claims.containsKey("tenant")
        assert (claims.get("aud") as HashSet).contains("trevorism.com")
    }

    @Test
    void testExchangeRefusesEveryCallerButAuthsOwnApp() {
        AccessTokenService accessTokenService = exchangingService()

        [
                caller("otherClientId", [type: TokenRequest.APP_TYPE, id: "1"]),
                caller("authClientId", [type: TokenRequest.USER_TYPE, id: "2"]),
                caller("authClientId", [type: AccessTokenMinter.AUTH_SERVICE_ENTITY_TYPE, id: "5734899076038656"]),
                caller("authClientId", [type: TokenRequest.APP_TYPE, id: "5734899076038656", tenant: "tenant-1"]),
                null
        ].each { Authentication refused ->
            AuthException exception = assertThrows(AuthException, () -> accessTokenService.exchangeForAuthServiceToken(refused, "tenant-2", null))
            assert exception.message == "Unable to issue an auth service token"
        }
    }

    @Test
    void testExchangeRefusesEveryoneWhenAuthHasNoClientId() {
        AccessTokenService accessTokenService = signingService()
        assert !accessTokenService.isOwnApp(caller(null, [type: TokenRequest.APP_TYPE]))
        assert !accessTokenService.isOwnApp(caller("", [type: TokenRequest.APP_TYPE]))
    }

    @Test
    void testUserRecordInATenantClaimingNoTenantIsRefused() {
        AccessTokenService accessTokenService = serviceSigningInUser(new User(id: "1", username: "alice", admin: true, active: true))
        assert !accessTokenService.getValidatedIdentity(signInRequest(TokenRequest.USER_TYPE, "t1"))
    }

    @Test
    void testUserRecordInATenantClaimingAnotherTenantIsRefused() {
        AccessTokenService accessTokenService = serviceSigningInUser(new User(id: "1", username: "alice", admin: true, active: true, tenantGuid: "t2"))
        assert !accessTokenService.getValidatedIdentity(signInRequest(TokenRequest.USER_TYPE, "t1"))
    }

    @Test
    void testAppRecordInATenantClaimingNoTenantIsRefused() {
        AccessTokenService accessTokenService = serviceSigningInApp(new App(id: "1", clientId: "alice", active: true))
        assert !accessTokenService.getValidatedIdentity(signInRequest(TokenRequest.APP_TYPE, "t1"))
    }

    @Test
    void testRecordBelongingToItsTenantIsValidated() {
        User record = new User(id: "1", username: "alice", admin: true, active: true, tenantGuid: "t1")
        AccessTokenService accessTokenService = serviceSigningInUser(record)
        assert accessTokenService.getValidatedIdentity(signInRequest(TokenRequest.USER_TYPE, "t1")).is(record)
    }

    @Test
    void testPlatformRecordScopedToATenantIsValidated() {
        App record = new App(id: "1", clientId: "alice", active: true, tenantGuid: "t1")
        AccessTokenService accessTokenService = serviceSigningInApp(record)
        assert accessTokenService.getValidatedIdentity(signInRequest(TokenRequest.APP_TYPE, null)).is(record)
    }

    @Test
    void testGoogleSignInIssuesTheMatchingAccountsToken() {
        Map lookup = [:]
        AccessTokenService accessTokenService = oauthServiceFor(activeAccount([tenantGuid: "t1", permissions: "R"]), lookup)

        String token = accessTokenService.issueTokenFromOauthProvider(SupportedOauth2Provider.Google, googleClaims("Alice@Trevorism.com", true), "t1")

        Claims claims = parseClaims(token)
        assert claims.getSubject() == "alice"
        assert claims.get("role") == Roles.USER
        assert claims.get("tenant") == "t1"
        assert claims.get("permissions") == "R"
        assert lookup == [tenantGuid: "t1", email: "alice@trevorism.com"]
    }

    @Test
    void testGoogleSignInWithUnverifiedEmailIsRefused() {
        AccessTokenService accessTokenService = oauthServiceFor(activeAccount())
        assertThrows(AuthException, () -> accessTokenService.issueTokenFromOauthProvider(SupportedOauth2Provider.Google, googleClaims("alice@trevorism.com", false), "t1"))
    }

    @Test
    void testOauthSignInWithoutEmailIsRefused() {
        AccessTokenService accessTokenService = oauthServiceFor(activeAccount())
        assertThrows(AuthException, () -> accessTokenService.issueTokenFromOauthProvider(SupportedOauth2Provider.Google, signInClaims([email_verified: true]), "t1"))
    }

    @Test
    void testOauthSignInWithoutMatchingAccountIsRefused() {
        AccessTokenService accessTokenService = oauthServiceFor(null)
        assertThrows(AuthException, () -> accessTokenService.issueTokenFromOauthProvider(SupportedOauth2Provider.Google, googleClaims("alice@trevorism.com", true), "t1"))
    }

    @Test
    void testOauthSignInForInactiveAccountIsRefused() {
        AccessTokenService accessTokenService = oauthServiceFor(activeAccount([active: false]))
        assertThrows(AuthException, () -> accessTokenService.issueTokenFromOauthProvider(SupportedOauth2Provider.Google, googleClaims("alice@trevorism.com", true), "t1"))
    }

    @Test
    void testOauthSignInForExpiredAccountIsRefused() {
        AccessTokenService accessTokenService = oauthServiceFor(activeAccount([dateExpired: new Date(0)]))
        assertThrows(AuthException, () -> accessTokenService.issueTokenFromOauthProvider(SupportedOauth2Provider.Google, googleClaims("alice@trevorism.com", true), "t1"))
    }

    @Test
    void testMicrosoftSignInNeedsNoEmailVerifiedClaim() {
        AccessTokenService accessTokenService = oauthServiceFor(activeAccount())
        String token = accessTokenService.issueTokenFromOauthProvider(SupportedOauth2Provider.Microsoft, signInClaims([email: "alice@trevorism.com"]), null)
        assert parseClaims(token).getSubject() == "alice"
    }

    @Test
    void testOauthSignInRefusesAnAccountInATenantClaimingNoTenant() {
        AccessTokenService accessTokenService = oauthServiceFor(activeAccount([admin: true]))
        assertThrows(AuthException, () -> accessTokenService.issueTokenFromOauthProvider(SupportedOauth2Provider.Google, googleClaims("alice@trevorism.com", true), "t1"))
    }

    @Test
    void testOauthSignInRefusesAnAccountClaimingAnotherTenant() {
        AccessTokenService accessTokenService = oauthServiceFor(activeAccount([tenantGuid: "t2"]))
        assertThrows(AuthException, () -> accessTokenService.issueTokenFromOauthProvider(SupportedOauth2Provider.Google, googleClaims("alice@trevorism.com", true), "t1"))
    }

    private static AccessTokenService serviceSigningInUser(User record) {
        AccessTokenService accessTokenService = signingService()
        accessTokenService.tenantUserService = [authenticate: { TokenRequest req -> record }] as TenantUserService
        return accessTokenService
    }

    private static AccessTokenService serviceSigningInApp(App record) {
        AccessTokenService accessTokenService = signingService()
        accessTokenService.appRegistrationService = [authenticate: { TokenRequest req -> record }] as AppRegistrationService
        return accessTokenService
    }

    private static TokenRequest signInRequest(String type, String tenantGuid) {
        return new TokenRequest(id: "alice", password: "password", type: type, tenantGuid: tenantGuid)
    }

    private static AccessTokenService redeemingServiceFor(User reloaded, Map lookup = [:]) {
        AccessTokenService accessTokenService = signingService()
        accessTokenService.tenantUserService = [getIdentity: { TokenRequest req ->
            lookup.tenantGuid = req.tenantGuid
            reloaded
        }] as TenantUserService
        return accessTokenService
    }

    private static AccessTokenService oauthServiceFor(User account, Map lookup = [:]) {
        AccessTokenService accessTokenService = signingService()
        accessTokenService.tenantUserService = [getIdentityByEmail: { String tenantGuid, String email ->
            lookup.tenantGuid = tenantGuid
            lookup.email = email
            account
        }] as TenantUserService
        return accessTokenService
    }

    private static User activeAccount(Map overrides = [:]) {
        User user = new User(id: "5", username: "alice", email: "alice@trevorism.com", active: true,
                dateExpired: Date.from(Instant.now().plus(1, ChronoUnit.DAYS)))
        overrides.each { key, value -> user[key] = value }
        return user
    }

    private static Jws<Claims> googleClaims(String email, boolean emailVerified) {
        return signInClaims([email: email, email_verified: emailVerified])
    }

    @Test
    void testCanaryTokenIsAShortLivedRs256SystemToken() {
        AccessTokenService accessTokenService = signingService()

        Jws<Claims> jws = Jwts.parser().verifyWith(SIGNER.publishedKeys().first().publicKey).build()
                .parseSignedClaims(accessTokenService.issueCanaryToken("admin"))

        assert jws.header.algorithm == "RS256"
        assert jws.payload.subject == "admin"
        assert jws.payload.issuer == "https://trevorism.com"
        assert jws.payload.audience.contains("trevorism.com")
        assert jws.payload.get("role") == Roles.SYSTEM
        assert jws.payload.id
        assert jws.payload.expiration.time - jws.payload.issuedAt.time == AccessTokenMinter.ACCESS_TOKEN_LIFETIME.toMillis()
    }

    private static Jws<Claims> signInClaims(Map values) {
        Claims claims = Jwts.claims().add(values).build()
        return [getPayload: { -> claims }] as Jws<Claims>
    }

    private static AccessTokenService exchangingService() {
        AccessTokenService accessTokenService = signingService()
        accessTokenService.propertiesProvider = [getProperty: { String key -> [clientId: "authClientId"][key] }] as PropertiesProvider
        return accessTokenService
    }

    private static Authentication caller(String name, Map<String, Object> attributes) {
        return [getName: { -> name }, getAttributes: { -> attributes }, getRoles: { -> [Roles.SYSTEM] }] as Authentication
    }

    private static Claims lifetimeClaims(Instant issuedAt, Instant expiration) {
        return Jwts.claims()
                .issuedAt(issuedAt ? Date.from(issuedAt) : null)
                .expiration(expiration ? Date.from(expiration) : null)
                .build()
    }

    static Claims parseClaims(String token) {
        return Jwts.parser()
                .verifyWith(SIGNER.publishedKeys().first().publicKey)
                .build()
                .parseSignedClaims(token)
                .payload
    }

    private static Claims refreshClaims(String token) {
        return Jwts.claims().add(RefreshJws.verifiedClaims(token, REFRESH_MAC)).build()
    }

    private static void assertTokenDecodes(String token) {
        Jws<Claims> decoded = Jwts.parser()
                .verifyWith(SIGNER.publishedKeys().first().publicKey)
                .build()
                .parseSignedClaims(token)

        assert decoded.payload.get("iss") == "https://trevorism.com"
        assert (decoded.payload.get("aud") as HashSet).contains("testAudience")
        assert decoded.payload.get("sub") == "testUsername"
    }

    @Test
    void testRefreshTokenIsAnHs256RefreshJwsSignedWithTheActiveKey() {
        String token = signingService().issueRefreshToken(new User(id: "1", username: "alice", tenantGuid: "t1"), "service.trevorism.com")

        Map header = new Gson().fromJson(new String(Base64.urlDecoder.decode(token.tokenize(".")[0]), StandardCharsets.UTF_8), Map)
        Claims claims = refreshClaims(token)
        assert header == [alg: "HS256", typ: "rt+jwt", kid: LocalRefreshTokenMac.LOCAL_KEY_ID]
        assert claims.subject == "alice"
        assert claims.issuer == AccessTokenMinter.ISSUER
        assert claims.id
        assert claims.get("dbId") == "1"
        assert claims.get("tenant") == "t1"
        assert claims.expiration.time - claims.issuedAt.time == AccessTokenService.ONE_DAY_IN_SECONDS * 1000L
    }

    @Test
    void testRefreshTokenSignedWithTheFormerSharedKeyIsRefused() {
        AccessTokenService accessTokenService = redeemingServiceFor(new User(id: "1", username: "alice", active: true))

        AuthException exception = assertThrows(AuthException, () -> accessTokenService.redeemRefreshToken(legacyRefreshToken("alice", "1")))
        assert exception.message == "Invalid or expired refresh token"
    }

    @Test
    void testRefreshTokenWithATamperedPayloadIsRefused() {
        AccessTokenService accessTokenService = signingService()
        String[] parts = accessTokenService.issueRefreshToken(new User(id: "1", username: "alice"), null).split("\\.")
        String payload = new String(Base64.urlDecoder.decode(parts[1]), StandardCharsets.UTF_8).replace('"alice"', '"admin"')

        String forged = "${parts[0]}.${RsaJws.encode(payload.getBytes(StandardCharsets.UTF_8))}.${parts[2]}"

        AuthException exception = assertThrows(AuthException, () -> accessTokenService.validateRefreshToken(forged))
        assert exception.message == "Invalid or expired refresh token"
    }

    @Test
    void testRefreshTokenSignedWithAnotherKeyIsRefused() {
        AccessTokenService issuer = signingService()
        issuer.refreshTokenMac = new LocalRefreshTokenMac()
        String refreshToken = issuer.issueRefreshToken(new User(id: "1", username: "alice"), null)

        assertThrows(AuthException, () -> signingService().validateRefreshToken(refreshToken))
    }

    @Test
    void testRefreshTokenIsAcceptedUntilItExpires() {
        AccessTokenService accessTokenService = signingService()
        String refreshToken = accessTokenService.issueRefreshToken(new User(id: "1", username: "alice"), null)

        accessTokenService.clock = Clock.offset(Clock.systemUTC(), Duration.ofSeconds(AccessTokenService.ONE_DAY_IN_SECONDS - 5))
        assert accessTokenService.validateRefreshToken(refreshToken).subject == "alice"

        accessTokenService.clock = Clock.offset(Clock.systemUTC(), Duration.ofSeconds(AccessTokenService.ONE_DAY_IN_SECONDS + 1))
        AuthException exception = assertThrows(AuthException, () -> accessTokenService.validateRefreshToken(refreshToken))
        assert exception.message == "Invalid or expired refresh token"
    }

    @Test
    void testRefreshTokenWithoutExpiryIsRefused() {
        String refreshToken = RefreshJws.compact(refreshTokenClaims([exp: null]), REFRESH_MAC)
        assertThrows(AuthException, () -> signingService().validateRefreshToken(refreshToken))
    }

    @Test
    void testRefreshTokenFromAnotherIssuerOrForAnotherAudienceIsRefused() {
        [
                [iss: "https://example.com"],
                [iss: null],
                [aud: ["trevorism.com"]],
                [aud: null]
        ].each { Map overrides ->
            String refreshToken = RefreshJws.compact(refreshTokenClaims(overrides), REFRESH_MAC)
            AuthException exception = assertThrows(AuthException, () -> signingService().validateRefreshToken(refreshToken))
            assert exception.message == "Invalid or expired refresh token"
        }
    }

    @Test
    void testRefreshTokenThatOutlivesADayIsRefused() {
        long issuedAt = Instant.now().epochSecond
        String refreshToken = RefreshJws.compact(refreshTokenClaims([iat: issuedAt, exp: issuedAt + 2 * AccessTokenService.ONE_DAY_IN_SECONDS]), REFRESH_MAC)

        AuthException exception = assertThrows(AuthException, () -> signingService().validateRefreshToken(refreshToken))
        assert exception.message == "Invalid refresh token"
    }

    @Test
    void testRefreshSignedTokenThatIsNotARefreshTokenIsRefused() {
        String refreshToken = RefreshJws.compact(refreshTokenClaims([entityType: TokenRequest.USER_TYPE]), REFRESH_MAC)

        AuthException exception = assertThrows(AuthException, () -> signingService().validateRefreshToken(refreshToken))
        assert exception.message == "Invalid refresh token"
    }

    @Test
    void testAccessTokenIsNeverAcceptedAsARefreshToken() {
        AccessTokenService accessTokenService = signingService()
        String accessToken = accessTokenService.issueToken(new User(id: "1", username: "alice"), AccessTokenService.REFRESH_AUDIENCE)

        AuthException exception = assertThrows(AuthException, () -> accessTokenService.validateRefreshToken(accessToken))
        assert exception.message == "Invalid or expired refresh token"
    }

    @Test
    void testKmsFailureWhileVerifyingARefreshTokenIsASigningFailureNotAnInvalidToken() {
        AccessTokenService accessTokenService = signingService()
        String refreshToken = accessTokenService.issueRefreshToken(new User(id: "1", username: "alice"), null)
        accessTokenService.refreshTokenMac = [verifies: { String keyId, byte[] input, byte[] mac -> throw new SigningException("KMS is unavailable") }] as RefreshTokenMac

        assertThrows(SigningException, () -> accessTokenService.validateRefreshToken(refreshToken))
        assertThrows(SigningException, () -> accessTokenService.redeemRefreshToken(refreshToken))
    }

    private static Map<String, Object> refreshTokenClaims(Map<String, Object> overrides) {
        long issuedAt = Instant.now().epochSecond
        Map<String, Object> claims = [sub: "alice", iss: AccessTokenMinter.ISSUER, aud: [AccessTokenService.REFRESH_AUDIENCE], iat: issuedAt,
                                      exp: issuedAt + 3600, dbId: "1", entityType: TokenRequest.REFRESH_TYPE]
        claims.putAll(overrides)
        return claims.findAll { it.value != null }
    }

    private static String legacyRefreshToken(String subject, String dbId) {
        return Jwts.builder()
                .subject(subject)
                .issuer(AccessTokenMinter.ISSUER)
                .issuedAt(new Date())
                .expiration(Date.from(Instant.now().plusSeconds(AccessTokenService.ONE_DAY_IN_SECONDS)))
                .audience().add(AccessTokenService.REFRESH_AUDIENCE).and()
                .claims([dbId: dbId, entityType: TokenRequest.REFRESH_TYPE, targetAudience: "trevorism.com"])
                .signWith(Jwts.SIG.HS512.key().build())
                .compressWith(Jwts.ZIP.GZIP)
                .compact()
    }

    private static Map<String, Object> refreshClaims(String subject, long issuedAt, Long expiresAt) {
        Map<String, Object> claims = [sub: subject, iss: AccessTokenMinter.ISSUER, aud: [AccessTokenService.REFRESH_AUDIENCE],
                                      iat: issuedAt, exp: expiresAt, entityType: TokenRequest.REFRESH_TYPE]
        return claims.findAll { it.value != null }
    }
}
