package com.trevorism.auth.service

import com.google.gson.Gson
import com.trevorism.ClaimProperties
import com.trevorism.JwksKeyCache
import com.trevorism.TokenVerifier
import com.trevorism.auth.model.App
import com.trevorism.auth.model.TokenRequest
import com.trevorism.auth.model.User
import com.trevorism.auth.signing.LocalTokenSigner
import com.trevorism.auth.signing.TrustedKeysSource
import com.trevorism.secure.Roles
import org.junit.jupiter.api.Test

import java.nio.charset.StandardCharsets
import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset

class AccessTokenMinterTest {

    static final LocalTokenSigner SIGNER = new LocalTokenSigner()
    static final Gson gson = new Gson()

    private final Instant now = Instant.ofEpochSecond(Instant.now().epochSecond)
    private final Clock clock = Clock.fixed(now, ZoneOffset.UTC)
    private final AccessTokenMinter minter = new AccessTokenMinter(tokenSigner: SIGNER, clock: clock)
    private final TokenVerifier verifier = new TokenVerifier(new JwksKeyCache(new TrustedKeysSource(SIGNER, null), clock), null, clock)

    @Test
    void testAccessTokenIsAnUncompressedRs256AccessTokenNamingItsKey() {
        Map header = segment(minter.accessToken(new User(id: "1", username: "alice"), null), 0)

        assert header == [alg: "RS256", typ: "at+jwt", kid: SIGNER.publishedKeys().first().kid]
    }

    @Test
    void testAccessTokenLivesFifteenMinutesFromASingleInstant() {
        Map claims = segment(minter.accessToken(new User(id: "1", username: "alice"), null), 1)

        assert claims.iat == now.epochSecond
        assert claims.exp == now.epochSecond + 15 * 60
    }

    @Test
    void testInternalTokenLivesTwoHoursFromASingleInstant() {
        Map claims = segment(minter.internalToken(new User(id: "1", username: "alice"), null, "t1"), 1)

        assert claims.iat == now.epochSecond
        assert claims.exp == now.epochSecond + 2 * 60 * 60
    }

    @Test
    void testEveryTokenHasItsOwnId() {
        User user = new User(id: "1", username: "alice")
        assert segment(minter.accessToken(user, null), 1).jti != segment(minter.accessToken(user, null), 1).jti
    }

    @Test
    void testAudienceDefaultsToTrevorism() {
        assert segment(minter.accessToken(new User(id: "1", username: "alice"), null), 1).aud == ["trevorism.com"]
        assert segment(minter.accessToken(new User(id: "1", username: "alice"), ""), 1).aud == ["trevorism.com"]
        assert segment(minter.accessToken(new User(id: "1", username: "alice"), "memo.trevorism.com"), 1).aud == ["memo.trevorism.com"]
    }

    @Test
    void testRoleFollowsTheIdentity() {
        assert verifier.verify(minter.accessToken(new User(id: "1", username: "alice"), null)).role == Roles.USER
        assert verifier.verify(minter.accessToken(new User(id: "1", username: "alice", admin: true), null)).role == Roles.ADMIN
        assert verifier.verify(minter.accessToken(new User(id: "1", username: "alice", admin: true, tenantGuid: "t1"), null)).role == Roles.TENANT_ADMIN
        assert verifier.verify(minter.accessToken(new App(id: "2", clientId: "client"), null)).role == Roles.SYSTEM
    }

    @Test
    void testStrictVerifierReadsTheIdentityFromAnAccessToken() {
        ClaimProperties claims = verifier.verify(minter.accessToken(new User(id: "1", username: "alice", tenantGuid: "t1", permissions: "CR"), "memo.trevorism.com"))

        assert claims.subject == "alice"
        assert claims.id == "1"
        assert claims.type == TokenRequest.USER_TYPE
        assert claims.tenant == "t1"
        assert claims.permissions == "CR"
        assert claims.issuer == AccessTokenMinter.ISSUER
        assert claims.audience == ["memo.trevorism.com"] as Set
        assert claims.expiration == now.plusSeconds(15 * 60)
    }

    @Test
    void testStrictVerifierReadsAnInternalToken() {
        ClaimProperties claims = verifier.verify(minter.internalToken(new App(id: "2", clientId: "client", permissions: ""), null, "t1"))

        assert claims.role == Roles.INTERNAL
        assert claims.id == "2"
        assert claims.type == TokenRequest.APP_TYPE
        assert claims.tenant == "t1"
        assert claims.permissions == ""
    }

    @Test
    void testInternalTokenWithoutTenantOrPermissionsOmitsThem() {
        Map claims = segment(minter.internalToken(new App(id: "2", clientId: "client"), null, null), 1)

        assert !claims.containsKey("tenant")
        assert !claims.containsKey("permissions")
    }

    @Test
    void testStrictVerifierReadsAnAuthServiceToken() {
        ClaimProperties claims = verifier.verify(minter.authServiceToken(new App(id: "5734899076038656", clientId: "authClientId", tenantGuid: "t1"), null))

        assert claims.role == Roles.SYSTEM
        assert claims.type == AccessTokenMinter.AUTH_SERVICE_ENTITY_TYPE
        assert claims.subject == "authClientId"
        assert claims.tenant == "t1"
    }

    @Test
    void testCanaryTokenIsASystemAppToken() {
        ClaimProperties claims = verifier.verify(minter.canaryToken("admin"))

        assert claims.subject == "admin"
        assert claims.role == Roles.SYSTEM
        assert claims.type == TokenRequest.APP_TYPE
        assert !claims.id
    }

    @Test
    void testIdentityWithoutTenantOrPermissionsOmitsThem() {
        Map claims = segment(minter.accessToken(new User(id: "1", username: "alice", permissions: ""), null), 1)

        assert !claims.containsKey("tenant")
        assert !claims.containsKey("permissions")
    }

    private static Map segment(String token, int index) {
        return gson.fromJson(new String(Base64.urlDecoder.decode(token.tokenize(".")[index]), StandardCharsets.UTF_8), Map).collectEntries { key, value ->
            [(key): value instanceof Double && value == Math.floor(value) ? (value as long) : value]
        }
    }
}
