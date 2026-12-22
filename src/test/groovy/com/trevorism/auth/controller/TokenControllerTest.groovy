package com.trevorism.auth.controller

import com.trevorism.auth.errors.AuthException
import com.trevorism.auth.model.AuthServiceTokenRequest
import com.trevorism.auth.model.HandoffRedeemRequest
import com.trevorism.auth.model.HandoffRequest
import com.trevorism.auth.model.HandoffResponse
import com.trevorism.auth.model.HandoffTokens
import com.trevorism.auth.model.Identity
import com.trevorism.auth.model.InternalTokenRequest
import com.trevorism.auth.model.RedeemRequest
import com.trevorism.auth.model.TokenRequest
import com.trevorism.auth.service.HandoffService
import com.trevorism.auth.service.RedirectUriPolicy
import com.trevorism.auth.service.TokenService
import io.micronaut.http.HttpRequest
import io.micronaut.http.cookie.Cookie
import com.trevorism.secure.Roles
import io.micronaut.security.authentication.Authentication
import org.junit.jupiter.api.Test

import static org.junit.jupiter.api.Assertions.assertThrows

class TokenControllerTest {

    private static final String FAKE_TOKEN = "eyzz.asdf.gdsfg"


    @Test
    void testBadTokenRequest() {
        TokenController tokenController = new TokenController()
        tokenController.tokenService = [getValidatedIdentity: {tr -> null as Identity}, issueToken: {u,aud -> FAKE_TOKEN}] as TokenService
        assertThrows(AuthException, () -> tokenController.createToken(new TokenRequest()))
    }

    @Test
    void testBadTokenUserRequest() {
        TokenController tokenController = new TokenController()
        tokenController.tokenService = [getValidatedIdentity: {tr -> null as Identity}, issueToken: {u,aud -> FAKE_TOKEN}] as TokenService
        assertThrows(AuthException, () -> tokenController.createToken(new TokenRequest(type: TokenRequest.USER_TYPE)))
    }

    @Test
    void testGetUserToken() {
        TokenController tokenController = new TokenController()
        tokenController.tokenService = [getValidatedIdentity: {tr -> { } as Identity}, issueToken: {u,aud -> FAKE_TOKEN}] as TokenService
        assert FAKE_TOKEN == tokenController.createToken(new TokenRequest(id:"username", password: "password", type: TokenRequest.USER_TYPE))
    }

    @Test
    void testGetAppToken() {
        TokenController tokenController = new TokenController()
        tokenController.tokenService = [getValidatedIdentity: {tr -> { } as Identity}, issueToken: {u,aud -> FAKE_TOKEN}] as TokenService
        assert FAKE_TOKEN == tokenController.createToken(new TokenRequest(id:"username", password: "password", type: TokenRequest.APP_TYPE))
    }

    @Test
    void testRedeemMissingRefreshTokenThrows() {
        TokenController tokenController = new TokenController()
        tokenController.tokenService = [redeemRefreshToken: {t -> FAKE_TOKEN}] as TokenService
        assertThrows(AuthException, () -> tokenController.redeemRefreshToken(new RedeemRequest()))
    }

    @Test
    void testRedeemRefreshToken() {
        TokenController tokenController = new TokenController()
        tokenController.tokenService = [redeemRefreshToken: {t -> FAKE_TOKEN}] as TokenService
        assert FAKE_TOKEN == tokenController.redeemRefreshToken(new RedeemRequest(refreshToken: "some.refresh.token"))
    }

    @Test
    void testCreateAuthServiceTokenPassesTheCallerTenantAndAudienceToTheExchange() {
        TokenController tokenController = new TokenController()
        List exchanged = []
        tokenController.tokenService = [exchangeForAuthServiceToken: { caller, tenantId, audience -> exchanged.addAll([caller, tenantId, audience]); FAKE_TOKEN }] as TokenService
        Authentication caller = [getName: { -> "authClientId" }, getAttributes: { -> [:] }] as Authentication

        assert FAKE_TOKEN == tokenController.createAuthServiceToken(new AuthServiceTokenRequest(tenantId: "tenant-1", audience: "aud"), caller)
        assert exchanged == [caller, "tenant-1", "aud"]
    }

    @Test
    void testCreateAuthServiceTokenWithoutABodyExchangesOutsideTenants() {
        TokenController tokenController = new TokenController()
        List exchanged = []
        tokenController.tokenService = [exchangeForAuthServiceToken: { caller, tenantId, audience -> exchanged.addAll([tenantId, audience]); FAKE_TOKEN }] as TokenService

        tokenController.createAuthServiceToken(null, [getName: { -> "authClientId" }, getAttributes: { -> [:] }] as Authentication)
        assert exchanged == [null, null]
    }

    @Test
    void testCreateInternalToken() {
        TokenController tokenController = new TokenController()
        tokenController.tokenService = [issueInternalToken: {u,v,w -> FAKE_TOKEN}] as TokenService
        String token = tokenController.createInternalToken(new InternalTokenRequest(subject: "sub", audience: "aud", tenantId: "tenant"),
                [getRoles: { -> [Roles.ADMIN]}, getAttributes: { -> [:]}] as Authentication)
        assert FAKE_TOKEN == token
    }

    @Test
    void testCreateInternalTokenOutsideAnyTenantMayNameAnyTenant() {
        assert "tenant2" == tenantIssuedFor(new InternalTokenRequest(subject: "sub", tenantId: "tenant2"), systemCaller(null))
    }

    @Test
    void testCreateInternalTokenOutsideAnyTenantWithoutTenantStaysOutsideTenants() {
        assert null == tenantIssuedFor(new InternalTokenRequest(subject: "sub"), systemCaller(null))
    }

    @Test
    void testCreateInternalTokenInTenantForItsOwnTenant() {
        assert "tenant1" == tenantIssuedFor(new InternalTokenRequest(subject: "sub", tenantId: "tenant1"), systemCaller("tenant1"))
    }

    @Test
    void testCreateInternalTokenInTenantWithoutTenantStaysInItsTenant() {
        assert "tenant1" == tenantIssuedFor(new InternalTokenRequest(subject: "sub"), systemCaller("tenant1"))
    }

    @Test
    void testCreateInternalTokenInTenantForAnotherTenantIsRefused() {
        boolean issued = false
        TokenController tokenController = new TokenController()
        tokenController.tokenService = [issueInternalToken: { identity, audience, tenantId -> issued = true; FAKE_TOKEN }] as TokenService
        assertThrows(AuthException, () -> tokenController.createInternalToken(new InternalTokenRequest(subject: "sub", tenantId: "tenant2"), systemCaller("tenant1")))
        assert !issued
    }

    @Test
    void testInternalTokenKeepsTheCallersPermissions() {
        assert "R" == permissionsIssuedFor(systemCaller("tenant1", "R"))
    }

    @Test
    void testInternalTokenKeepsAnEmptyPermissionSet() {
        assert "" == permissionsIssuedFor(systemCaller(null, ""))
    }

    @Test
    void testInternalTokenForAnUnrestrictedCallerStaysUnrestricted() {
        assert null == permissionsIssuedFor(systemCaller(null))
    }

    private static String tenantIssuedFor(InternalTokenRequest request, Authentication caller) {
        String issuedTenant = "not issued"
        TokenController tokenController = new TokenController()
        tokenController.tokenService = [issueInternalToken: { identity, audience, tenantId -> issuedTenant = tenantId; FAKE_TOKEN }] as TokenService
        assert FAKE_TOKEN == tokenController.createInternalToken(request, caller)
        return issuedTenant
    }

    private static String permissionsIssuedFor(Authentication caller) {
        String issuedPermissions = "not issued"
        TokenController tokenController = new TokenController()
        tokenController.tokenService = [issueInternalToken: { identity, audience, tenantId -> issuedPermissions = identity.permissions; FAKE_TOKEN }] as TokenService
        assert FAKE_TOKEN == tokenController.createInternalToken(new InternalTokenRequest(subject: "sub"), caller)
        return issuedPermissions
    }

    private static Authentication systemCaller(String tenant, String permissions = null) {
        Map attributes = [id: "app1", tenant: tenant, permissions: permissions].findAll { it.value != null }
        return [getRoles: { -> [Roles.SYSTEM] }, getAttributes: { -> attributes }] as Authentication
    }

    @Test
    void testCreateHandoffCodeUsesBearerToken() {
        TokenController tokenController = new TokenController()
        Map captured = [:]
        tokenController.handoffService = [createCode: { auth, access, refresh, uri -> captured << [access: access, refresh: refresh, uri: uri]; new HandoffResponse(code: "1.abc", expiresInSeconds: 60) }] as HandoffService
        HttpRequest<?> request = HttpRequest.POST("/token/handoff", "{}").header("Authorization", "Bearer " + FAKE_TOKEN)

        HandoffResponse response = tokenController.createHandoffCode(new HandoffRequest(redirectUri: "https://a.trevorism.com/api/auth/callback", refreshToken: "r.t"), fakeAuthentication(), request)

        assert response.code == "1.abc"
        assert captured.access == FAKE_TOKEN
        assert captured.refresh == "r.t"
        assert captured.uri == "https://a.trevorism.com/api/auth/callback"
    }

    @Test
    void testCreateHandoffCodeFallsBackToSessionCookie() {
        TokenController tokenController = new TokenController()
        String seen = null
        tokenController.handoffService = [createCode: { auth, access, refresh, uri -> seen = access; new HandoffResponse(code: "1.abc", expiresInSeconds: 60) }] as HandoffService
        HttpRequest<?> request = HttpRequest.POST("/token/handoff", "{}").cookie(Cookie.of("session", FAKE_TOKEN))

        tokenController.createHandoffCode(new HandoffRequest(redirectUri: "https://a.trevorism.com/api/auth/callback"), fakeAuthentication(), request)
        assert seen == FAKE_TOKEN
    }

    @Test
    void testExtractCallerTokenIsNullWithoutCredentials() {
        assert TokenController.extractCallerToken(HttpRequest.POST("/token/handoff", "{}")) == null
        assert TokenController.extractCallerToken(HttpRequest.POST("/token/handoff", "{}").header("Authorization", "Basic abc")) == null
    }

    @Test
    void testRedeemHandoffCode() {
        TokenController tokenController = new TokenController()
        tokenController.handoffService = [redeemCode: { code, uri -> new HandoffTokens(accessToken: FAKE_TOKEN, refreshToken: "r.t") }] as HandoffService
        HandoffTokens tokens = tokenController.redeemHandoffCode(new HandoffRedeemRequest(code: "1.abc", redirectUri: "https://a.trevorism.com/api/auth/callback"))
        assert tokens.accessToken == FAKE_TOKEN
        assert tokens.refreshToken == "r.t"
    }

    @Test
    void testRedeemHandoffCodeMissingCodeThrows() {
        TokenController tokenController = new TokenController()
        tokenController.handoffService = [redeemCode: { code, uri -> new HandoffTokens() }] as HandoffService
        assertThrows(AuthException, () -> tokenController.redeemHandoffCode(new HandoffRedeemRequest(redirectUri: "https://a.trevorism.com/api/auth/callback")))
        assertThrows(AuthException, () -> tokenController.redeemHandoffCode(null))
    }

    @Test
    void testIsRedirectAllowed() {
        TokenController tokenController = new TokenController()
        tokenController.redirectUriPolicy = [isAllowed: { String uri -> uri.startsWith("https://ok") }] as RedirectUriPolicy
        assert tokenController.isRedirectAllowed("https://ok.trevorism.com/api/auth/callback").allowed
        assert !tokenController.isRedirectAllowed("https://nope.example.org/api/auth/callback").allowed
    }

    @Test
    void testCanaryTokenIsIssuedToTheCallingAdmin() {
        TokenController tokenController = new TokenController()
        String issuedTo = null
        tokenController.tokenService = [issueCanaryToken: { String subject -> issuedTo = subject; FAKE_TOKEN }] as TokenService

        assert tokenController.createCanaryToken(fakeAuthentication()) == FAKE_TOKEN
        assert issuedTo == "tester"
    }

    private static Authentication fakeAuthentication() {
        return [getName: { -> "tester" }, getRoles: { -> [Roles.USER] }, getAttributes: { -> [:] }] as Authentication
    }

}
