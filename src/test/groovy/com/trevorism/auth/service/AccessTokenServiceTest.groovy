package com.trevorism.auth.service

import com.trevorism.auth.errors.AuthException
import com.trevorism.auth.model.App
import com.trevorism.auth.model.Identity
import com.trevorism.auth.model.SupportedOauth2Provider
import com.trevorism.auth.model.TokenRequest
import com.trevorism.auth.model.User
import com.trevorism.auth.signing.LocalTokenSigner
import com.trevorism.PropertiesProvider
import com.trevorism.secure.Roles
import io.jsonwebtoken.Claims
import io.jsonwebtoken.Jws
import io.jsonwebtoken.Jwts
import io.jsonwebtoken.io.Decoders
import io.jsonwebtoken.security.Keys
import io.micronaut.security.authentication.Authentication
import org.junit.jupiter.api.Test

import javax.crypto.SecretKey
import java.time.Instant
import java.time.temporal.ChronoUnit

import static org.junit.jupiter.api.Assertions.assertThrows

class AccessTokenServiceTest {

    public static final String TEST_SIGNING_KEY = "1234567890abcdefghijklmnopqrstuvwxyz1234567890abcdefghijklmnopqrstuvwxyz1234567890abcdefghijklmnopqrstuvwxyz"

    @Test
    void testIssueToken() {
        TokenService accessTokenService = new AccessTokenService()
        accessTokenService.propertiesProvider = [getProperty: {x -> return TEST_SIGNING_KEY }] as PropertiesProvider
        String token = accessTokenService.issueToken(new User(username: "testUsername"), "testAudience")

        assert token
        assertTokenDecodes(token)
    }

    @Test
    void testIssueTokenNullUserAudienceStillWorks() {
        TokenService accessTokenService = new AccessTokenService()
        accessTokenService.propertiesProvider = [getProperty: {x -> return TEST_SIGNING_KEY }] as PropertiesProvider
        String token = accessTokenService.issueToken(new User(), "")

        assert token
    }

    @Test
    void testAuthServiceTokenIsMarkedAsTheAuthService() {
        AccessTokenService accessTokenService = new AccessTokenService()
        accessTokenService.propertiesProvider = [getProperty: { x -> TEST_SIGNING_KEY }] as PropertiesProvider

        Claims claims = parseClaims(accessTokenService.issueAuthServiceToken(new App(id: "5734899076038656", clientId: "authClientId", tenantGuid: "tenant1"), null))

        assert claims.get("entityType") == AccessTokenService.AUTH_SERVICE_ENTITY_TYPE
        assert claims.get("role") == Roles.SYSTEM
        assert claims.get("dbId") == "5734899076038656"
        assert claims.get("tenant") == "tenant1"
        assert claims.getSubject() == "authClientId"
    }

    @Test
    void testAppTokensAreNeverMarkedAsTheAuthService() {
        AccessTokenService accessTokenService = new AccessTokenService()
        accessTokenService.propertiesProvider = [getProperty: { x -> TEST_SIGNING_KEY }] as PropertiesProvider

        Claims claims = parseClaims(accessTokenService.issueToken(new App(id: "5734899076038656", clientId: "authClientId"), null))

        assert claims.get("entityType") == TokenRequest.APP_TYPE
    }

    @Test
    void testInternalTokensAreNeverMarkedAsTheAuthService() {
        AccessTokenService accessTokenService = new AccessTokenService()
        accessTokenService.propertiesProvider = [getProperty: { x -> TEST_SIGNING_KEY }] as PropertiesProvider

        Claims claims = parseClaims(accessTokenService.issueInternalToken(new App(id: "5734899076038656", clientId: "authClientId"), null, "tenant1"))

        assert claims.get("entityType") == TokenRequest.APP_TYPE
    }

    @Test
    void testInternalTokenCarriesTheCallersPermissions() {
        AccessTokenService accessTokenService = new AccessTokenService()
        accessTokenService.propertiesProvider = [getProperty: { x -> TEST_SIGNING_KEY }] as PropertiesProvider

        Claims claims = parseClaims(accessTokenService.issueInternalToken(new App(id: "app1", clientId: "client1", permissions: "R"), null, "tenant1"))

        assert claims.get("permissions") == "R"
    }

    @Test
    void testInternalTokenKeepsAnEmptyPermissionSet() {
        AccessTokenService accessTokenService = new AccessTokenService()
        accessTokenService.propertiesProvider = [getProperty: { x -> TEST_SIGNING_KEY }] as PropertiesProvider

        Claims claims = parseClaims(accessTokenService.issueInternalToken(new App(id: "app1", clientId: "client1", permissions: ""), null, null))

        assert claims.get("permissions") == ""
    }

    @Test
    void testInternalTokenForAnUnrestrictedCallerHasNoPermissionsClaim() {
        AccessTokenService accessTokenService = new AccessTokenService()
        accessTokenService.propertiesProvider = [getProperty: { x -> TEST_SIGNING_KEY }] as PropertiesProvider

        Claims claims = parseClaims(accessTokenService.issueInternalToken(new App(id: "app1", clientId: "client1"), null, null))

        assert !claims.containsKey("permissions")
    }

    @Test
    void testIssueRefreshToken() {
        TokenService accessTokenService = new AccessTokenService()
        accessTokenService.propertiesProvider = [getProperty: {x -> return TEST_SIGNING_KEY }] as PropertiesProvider

        String token = accessTokenService.issueRefreshToken(new User(), null)
        assert token
    }

    @Test
    void testRefreshTokenAudienceIsPinned() {
        AccessTokenService accessTokenService = new AccessTokenService()
        accessTokenService.propertiesProvider = [getProperty: {x -> return TEST_SIGNING_KEY }] as PropertiesProvider

        String token = accessTokenService.issueRefreshToken(new User(username: "testUsername"), "service.trevorism.com")

        Claims claims = parseClaims(token)
        assert (claims.get("aud") as HashSet).contains(AccessTokenService.REFRESH_AUDIENCE)
        assert !(claims.get("aud") as HashSet).contains("service.trevorism.com")
        assert claims.get("targetAudience") == "service.trevorism.com"
        assert claims.get("entityType") == TokenRequest.REFRESH_TYPE
    }

    @Test
    void testRedeemRefreshTokenPreservesTargetAudience() {
        AccessTokenService accessTokenService = new AccessTokenService()
        accessTokenService.propertiesProvider = [getProperty: {x -> return TEST_SIGNING_KEY }] as PropertiesProvider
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
        AccessTokenService accessTokenService = new AccessTokenService()
        accessTokenService.propertiesProvider = [getProperty: {x -> return TEST_SIGNING_KEY }] as PropertiesProvider

        String accessToken = accessTokenService.issueToken(new User(username: "testUsername"), "service.trevorism.com")
        assertThrows(AuthException, () -> accessTokenService.redeemRefreshToken(accessToken))
    }

    @Test
    void testRedeemThrowsWhenIdentityInactive() {
        AccessTokenService accessTokenService = new AccessTokenService()
        accessTokenService.propertiesProvider = [getProperty: {x -> return TEST_SIGNING_KEY }] as PropertiesProvider
        accessTokenService.tenantUserService = [getIdentity: {TokenRequest req -> new User(username: "testUsername", active: false) }] as TenantUserService

        String refreshToken = accessTokenService.issueRefreshToken(new User(username: "testUsername"), null)
        assertThrows(AuthException, () -> accessTokenService.redeemRefreshToken(refreshToken))
    }

    @Test
    void testRedeemThrowsWhenIdentityNotFound() {
        AccessTokenService accessTokenService = new AccessTokenService()
        accessTokenService.propertiesProvider = [getProperty: {x -> return TEST_SIGNING_KEY }] as PropertiesProvider
        accessTokenService.tenantUserService = [getIdentity: {TokenRequest req -> null }] as TenantUserService

        String refreshToken = accessTokenService.issueRefreshToken(new User(username: "testUsername"), null)
        assertThrows(AuthException, () -> accessTokenService.redeemRefreshToken(refreshToken))
    }

    @Test
    void testRedeemRejectsTamperedToken() {
        AccessTokenService accessTokenService = new AccessTokenService()
        accessTokenService.propertiesProvider = [getProperty: {x -> return TEST_SIGNING_KEY }] as PropertiesProvider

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
        AccessTokenService accessTokenService = new AccessTokenService()
        accessTokenService.propertiesProvider = [getProperty: {x -> return TEST_SIGNING_KEY }] as PropertiesProvider

        String refreshToken = accessTokenService.issueRefreshToken(new User(username: "testUsername", tenantGuid: "tenant-1"), null)
        Claims claims = accessTokenService.validateRefreshToken(refreshToken)

        assert claims.subject == "testUsername"
        assert claims.get("tenant") == "tenant-1"
        assert claims.get("entityType") == TokenRequest.REFRESH_TYPE
    }

    @Test
    void testValidateRefreshTokenDoesNotLeakParserMessage() {
        AccessTokenService accessTokenService = new AccessTokenService()
        accessTokenService.propertiesProvider = [getProperty: {x -> return TEST_SIGNING_KEY }] as PropertiesProvider

        AuthException exception = assertThrows(AuthException, () -> accessTokenService.validateRefreshToken("not.a.validtoken"))
        assert exception.message == "Invalid or expired refresh token"
        assertThrows(AuthException, () -> accessTokenService.validateRefreshToken(null))
    }

    @Test
    void testRefreshTokenIssuedByAuthDoesNotOutliveTheRefreshLifetime() {
        AccessTokenService accessTokenService = new AccessTokenService()
        accessTokenService.propertiesProvider = [getProperty: {x -> return TEST_SIGNING_KEY }] as PropertiesProvider

        String refreshToken = accessTokenService.issueRefreshToken(new User(username: "testUsername"), null)

        assert !AccessTokenService.outlivesRefreshLifetime(parseClaims(refreshToken))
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
        AccessTokenService accessTokenService = new AccessTokenService()
        accessTokenService.propertiesProvider = [getProperty: {x -> return TEST_SIGNING_KEY }] as PropertiesProvider
        Instant issuedAt = Instant.now()
        String refreshToken = Jwts.builder()
                .subject("agent")
                .issuedAt(Date.from(issuedAt))
                .expiration(Date.from(issuedAt.plus(365, ChronoUnit.DAYS)))
                .claims([entityType: TokenRequest.REFRESH_TYPE])
                .signWith(Keys.hmacShaKeyFor(Decoders.BASE64.decode(TEST_SIGNING_KEY)))
                .compact()

        AuthException exception = assertThrows(AuthException, () -> accessTokenService.validateRefreshToken(refreshToken))
        assert exception.message == "Invalid refresh token"
    }

    @Test
    void testRedeemRefusesALongLivedRefreshToken() {
        AccessTokenService accessTokenService = new AccessTokenService()
        accessTokenService.propertiesProvider = [getProperty: {x -> return TEST_SIGNING_KEY }] as PropertiesProvider
        accessTokenService.tenantUserService = [getIdentity: { TokenRequest req -> new User(username: "agent", active: true) }] as TenantUserService
        Instant issuedAt = Instant.now()
        String refreshToken = Jwts.builder()
                .subject("agent")
                .issuedAt(Date.from(issuedAt))
                .claims([entityType: TokenRequest.REFRESH_TYPE])
                .signWith(Keys.hmacShaKeyFor(Decoders.BASE64.decode(TEST_SIGNING_KEY)))
                .compact()

        assertThrows(AuthException, () -> accessTokenService.redeemRefreshToken(refreshToken))
    }

    @Test
    void testOwnAppExchangesForAnAuthServiceTokenInTheRequestedTenant() {
        AccessTokenService accessTokenService = exchangingService()

        String token = accessTokenService.exchangeForAuthServiceToken(caller("authClientId", [type: TokenRequest.APP_TYPE, id: "5734899076038656"]), "tenant-1", "datastore.trevorism.com")

        Claims claims = parseClaims(token)
        assert claims.get("entityType") == AccessTokenService.AUTH_SERVICE_ENTITY_TYPE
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
                caller("authClientId", [type: AccessTokenService.AUTH_SERVICE_ENTITY_TYPE, id: "5734899076038656"]),
                caller("authClientId", [type: TokenRequest.APP_TYPE, id: "5734899076038656", tenant: "tenant-1"]),
                null
        ].each { Authentication refused ->
            AuthException exception = assertThrows(AuthException, () -> accessTokenService.exchangeForAuthServiceToken(refused, "tenant-2", null))
            assert exception.message == "Unable to issue an auth service token"
        }
    }

    @Test
    void testExchangeRefusesEveryoneWhenAuthHasNoClientId() {
        AccessTokenService accessTokenService = new AccessTokenService()
        accessTokenService.propertiesProvider = [getProperty: { String key -> key == "signingKey" ? TEST_SIGNING_KEY : null }] as PropertiesProvider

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
        AccessTokenService accessTokenService = new AccessTokenService()
        accessTokenService.tenantUserService = [validateCredentials: { TokenRequest req -> true },
                                                getIdentity        : { TokenRequest req -> record }] as TenantUserService
        return accessTokenService
    }

    private static AccessTokenService serviceSigningInApp(App record) {
        AccessTokenService accessTokenService = new AccessTokenService()
        accessTokenService.appRegistrationService = [validateCredentials: { TokenRequest req -> true },
                                                     getIdentity        : { String identifier -> record }] as AppRegistrationService
        return accessTokenService
    }

    private static TokenRequest signInRequest(String type, String tenantGuid) {
        return new TokenRequest(id: "alice", password: "password", type: type, tenantGuid: tenantGuid)
    }

    private static AccessTokenService redeemingServiceFor(User reloaded, Map lookup = [:]) {
        AccessTokenService accessTokenService = new AccessTokenService()
        accessTokenService.propertiesProvider = [getProperty: { x -> TEST_SIGNING_KEY }] as PropertiesProvider
        accessTokenService.tenantUserService = [getIdentity: { TokenRequest req ->
            lookup.tenantGuid = req.tenantGuid
            reloaded
        }] as TenantUserService
        return accessTokenService
    }

    private static AccessTokenService oauthServiceFor(User account, Map lookup = [:]) {
        AccessTokenService accessTokenService = new AccessTokenService()
        accessTokenService.propertiesProvider = [getProperty: { x -> TEST_SIGNING_KEY }] as PropertiesProvider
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
        LocalTokenSigner signer = new LocalTokenSigner()
        AccessTokenService accessTokenService = new AccessTokenService()
        accessTokenService.tokenSigner = signer

        Jws<Claims> jws = Jwts.parser().verifyWith(signer.publishedKeys().first().publicKey).build()
                .parseSignedClaims(accessTokenService.issueCanaryToken("admin"))

        assert jws.header.algorithm == "RS256"
        assert jws.payload.subject == "admin"
        assert jws.payload.issuer == "https://trevorism.com"
        assert jws.payload.audience.contains("trevorism.com")
        assert jws.payload.get("role") == Roles.SYSTEM
        assert jws.payload.id
        assert jws.payload.expiration.time - jws.payload.issuedAt.time == AccessTokenService.FIFTEEN_MINUTES_IN_SECONDS * 1000L
    }

    private static Jws<Claims> signInClaims(Map values) {
        Claims claims = Jwts.claims().add(values).build()
        return [getPayload: { -> claims }] as Jws<Claims>
    }

    private static AccessTokenService exchangingService() {
        AccessTokenService accessTokenService = new AccessTokenService()
        accessTokenService.propertiesProvider = [getProperty: { String key -> [signingKey: TEST_SIGNING_KEY, clientId: "authClientId"][key] }] as PropertiesProvider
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

    private static Claims parseClaims(String token) {
        SecretKey key = Keys.hmacShaKeyFor(Decoders.BASE64.decode(TEST_SIGNING_KEY))
        return Jwts.parser()
                .clockSkewSeconds(10)
                .verifyWith(key)
                .build()
                .parseSignedClaims(token)
                .payload
    }

    private static void assertTokenDecodes(String token) {
        SecretKey key = Keys.hmacShaKeyFor(Decoders.BASE64.decode(TEST_SIGNING_KEY))

        Jws<Claims> decoded = Jwts.parser()
                .clockSkewSeconds(10)
                .verifyWith(key)
                .build()
                .parseSignedClaims(token)

        assert decoded.payload.get("iss") == "https://trevorism.com"
        assert (decoded.payload.get("aud") as HashSet).contains("testAudience")
        assert decoded.payload.get("sub") == "testUsername"
    }
}
