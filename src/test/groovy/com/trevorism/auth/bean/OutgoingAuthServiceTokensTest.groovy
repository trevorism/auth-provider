package com.trevorism.auth.bean

import com.google.gson.Gson
import com.trevorism.ClaimProperties
import com.trevorism.JwksKeyCache
import com.trevorism.PropertiesProvider
import com.trevorism.TokenVerifier
import com.trevorism.auth.service.AccessTokenMinter
import com.trevorism.auth.signing.LocalTokenSigner
import com.trevorism.auth.signing.RsaJws
import com.trevorism.auth.signing.TrustedKeysSource
import com.trevorism.http.HeadersHttpResponse
import com.trevorism.http.HttpClient
import com.trevorism.http.util.InvalidRequestException
import com.trevorism.https.SecureHttpClientBase
import com.trevorism.secure.Roles
import org.junit.jupiter.api.Test

import java.nio.charset.StandardCharsets
import java.time.Clock
import java.time.Instant

import static org.junit.jupiter.api.Assertions.assertThrows

class OutgoingAuthServiceTokensTest {

    static final LocalTokenSigner SIGNER = new LocalTokenSigner()
    static final Gson gson = new Gson()

    @Test
    void testReleasedVersionsSignTheirOwnAuthServiceTokens() {
        AuthServiceTokenSource source = AuthServiceTokenSourceFactory.create([GAE_ENV: "standard", GAE_VERSION: "4-0-0"], properties(), minter(), new RecordingHttpClient())

        ClaimProperties claims = verify(source.authServiceToken("t1", "datastore.trevorism.com"))

        assert source instanceof CachedAuthServiceTokens
        assert source.@source instanceof SelfSignedAuthServiceTokens
        assert claims.type == AccessTokenMinter.AUTH_SERVICE_ENTITY_TYPE
        assert claims.role == Roles.SYSTEM
        assert claims.id == SelfSignedAuthServiceTokens.AUTH_APP_ID
        assert claims.subject == "authClientId"
        assert claims.tenant == "t1"
        assert claims.audience == ["datastore.trevorism.com"] as Set
    }

    @Test
    void testPullRequestAndLocalVersionsExchangeAppCredentialsWithProduction() {
        [[GAE_ENV: "standard", GAE_VERSION: "pr-35"], [:]].each { Map<String, String> environment ->
            AuthServiceTokenSource source = AuthServiceTokenSourceFactory.create(environment, properties(), minter(), new RecordingHttpClient())
            assert source.@source instanceof ExchangedAuthServiceTokens
        }
    }

    @Test
    void testSelfSignedTokensAreReusedPerTenantAndAudience() {
        AuthServiceTokenSource source = new CachedAuthServiceTokens(new SelfSignedAuthServiceTokens(minter(), "authClientId"), Clock.systemUTC())

        String rootToken = source.authServiceToken(null, null)

        assert source.authServiceToken(null, null) == rootToken
        assert source.authServiceToken("t1", null) != rootToken
        assert source.authServiceToken(null, "memo.trevorism.com") != rootToken
        assert verify(rootToken).tenant == null
    }

    @Test
    void testExchangeSignsInAsTheAppThenAsksForTheTenantsToken() {
        RecordingHttpClient httpClient = new RecordingHttpClient()
        ExchangedAuthServiceTokens source = new ExchangedAuthServiceTokens(httpClient, "authClientId", "authSecret", Clock.systemUTC())

        assert source.authServiceToken("t1", "datastore.trevorism.com") == httpClient.authServiceToken

        assert httpClient.posts*.url == [ExchangedAuthServiceTokens.TOKEN_URL, ExchangedAuthServiceTokens.EXCHANGE_URL]
        assert gson.fromJson(httpClient.posts[0].body, Map) == [id: "authClientId", password: "authSecret", type: "app"]
        assert httpClient.posts[0].headers == null
        assert gson.fromJson(httpClient.posts[1].body, Map) == [tenantId: "t1", audience: "datastore.trevorism.com"]
        assert httpClient.posts[1].headers == [Authorization: "Bearer ${httpClient.appToken}".toString()]
    }

    @Test
    void testExchangeReusesTheAppTokenUntilItNearlyExpires() {
        RecordingHttpClient httpClient = new RecordingHttpClient()
        ExchangedAuthServiceTokens source = new ExchangedAuthServiceTokens(httpClient, "authClientId", "authSecret", Clock.systemUTC())

        source.authServiceToken(null, null)
        source.authServiceToken("t1", null)

        assert httpClient.posts*.url == [ExchangedAuthServiceTokens.TOKEN_URL, ExchangedAuthServiceTokens.EXCHANGE_URL, ExchangedAuthServiceTokens.EXCHANGE_URL]
        assert gson.fromJson(httpClient.posts[1].body, Map) == [:]
    }

    @Test
    void testRefusedExchangeIsNotCached() {
        RecordingHttpClient httpClient = new RecordingHttpClient(refuseExchange: true)
        AuthServiceTokenSource source = new CachedAuthServiceTokens(new ExchangedAuthServiceTokens(httpClient, "authClientId", "authSecret", Clock.systemUTC()), Clock.systemUTC())

        assertThrows(InvalidRequestException, () -> source.authServiceToken(null, null))
        httpClient.refuseExchange = false

        assert source.authServiceToken(null, null) == httpClient.authServiceToken
    }

    @Test
    void testSecureHttpClientsSendTheTenantsAuthServiceToken() {
        List<List<String>> requested = []
        AuthServiceTokenSource source = { String tenantId, String audience -> requested << [tenantId, audience]; "token-for-${tenantId}".toString() } as AuthServiceTokenSource
        GenerateTokenSecureHttpClientProvider provider = new GenerateTokenSecureHttpClientProvider(authServiceTokenSource: source, singletonClient: new RecordingHttpClient())

        SecureHttpClientBase client = provider.getSecureHttpClient("t1", "datastore.trevorism.com") as SecureHttpClientBase

        assert client.obtainTokenStrategy.token == "token-for-t1"
        assert requested == [["t1", "datastore.trevorism.com"]]
    }

    private static AccessTokenMinter minter() {
        return new AccessTokenMinter(tokenSigner: SIGNER)
    }

    private static PropertiesProvider properties() {
        return [getProperty: { String key -> [clientId: "authClientId", clientSecret: "authSecret"][key] }] as PropertiesProvider
    }

    private static ClaimProperties verify(String token) {
        Clock clock = Clock.systemUTC()
        return new TokenVerifier(new JwksKeyCache(new TrustedKeysSource(SIGNER, null), clock), null, clock).verify(token)
    }

    static class RecordingHttpClient implements HttpClient {
        final List<Map> posts = []
        final String appToken = tokenExpiringIn(900, "app")
        final String authServiceToken = tokenExpiringIn(900, "auth")
        boolean refuseExchange = false

        private static String tokenExpiringIn(long seconds, String subject) {
            String claims = gson.toJson([sub: subject, exp: Instant.now().epochSecond + seconds])
            return "header.${RsaJws.encode(claims.getBytes(StandardCharsets.UTF_8))}.signature"
        }

        @Override
        String post(String url, String serialized) {
            posts << [url: url, body: serialized, headers: null]
            return appToken
        }

        @Override
        HeadersHttpResponse post(String url, String serialized, Map<String, String> headers) {
            posts << [url: url, body: serialized, headers: headers]
            if (refuseExchange) {
                throw new InvalidRequestException(new IllegalStateException("Forbidden"), 403)
            }
            return new HeadersHttpResponse(authServiceToken, [:], 200)
        }

        @Override
        String get(String url) { throw new UnsupportedOperationException() }

        @Override
        HeadersHttpResponse get(String url, Map<String, String> headers) { throw new UnsupportedOperationException() }

        @Override
        String put(String url, String serialized) { throw new UnsupportedOperationException() }

        @Override
        HeadersHttpResponse put(String url, String serialized, Map<String, String> headers) { throw new UnsupportedOperationException() }

        @Override
        String patch(String url, String serialized) { throw new UnsupportedOperationException() }

        @Override
        HeadersHttpResponse patch(String url, String serialized, Map<String, String> headers) { throw new UnsupportedOperationException() }

        @Override
        String delete(String url) { throw new UnsupportedOperationException() }

        @Override
        HeadersHttpResponse delete(String url, Map<String, String> headers) { throw new UnsupportedOperationException() }
    }
}
