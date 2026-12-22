package com.trevorism.auth.signing

import com.google.gson.Gson
import com.trevorism.HttpJwksSource
import com.trevorism.JwksSource
import com.trevorism.PropertiesProvider
import com.trevorism.TokenVerifier
import com.trevorism.auth.service.AccessTokenMinter
import com.trevorism.auth.model.User
import io.jsonwebtoken.Jwts
import io.jsonwebtoken.io.Decoders
import io.jsonwebtoken.security.Keys
import org.junit.jupiter.api.Test

import java.time.Instant

import static org.junit.jupiter.api.Assertions.assertThrows

class TrustedKeysTest {

    static final String SIGNING_KEY = "1234567890abcdefghijklmnopqrstuvwxyz1234567890abcdefghijklmnopqrstuvwxyz1234567890abcdefghijklmnopqrstuvwxyz"
    static final Map<String, String> RELEASED = [GAE_ENV: "standard", GAE_VERSION: "4-0-0"]
    static final Map<String, String> PULL_REQUEST = [GAE_ENV: "standard", GAE_VERSION: "pr-35"]

    private final LocalTokenSigner ownSigner = new LocalTokenSigner()
    private final LocalTokenSigner productionSigner = new LocalTokenSigner()

    @Test
    void testPublishesOnlyItsOwnKeysWithoutAProductionSource() {
        Map jwks = new Gson().fromJson(new TrustedKeysSource(ownSigner, null).fetchJwks(), Map)
        assert jwks.keys*.kid == [ownSigner.publishedKeys().first().kid]
    }

    @Test
    void testAddsProductionKeysToItsOwn() {
        Map jwks = new Gson().fromJson(new TrustedKeysSource(ownSigner, productionKeys()).fetchJwks(), Map)
        assert jwks.keys*.kid == [ownSigner.publishedKeys().first().kid, productionSigner.publishedKeys().first().kid]
    }

    @Test
    void testFailsWhenProductionKeysAreUnreadable() {
        assertThrows(IOException, () -> new TrustedKeysSource(ownSigner, { "{}" } as JwksSource).fetchJwks())
        assertThrows(IOException, () -> new TrustedKeysSource(ownSigner, { throw new IOException("down") } as JwksSource).fetchJwks())
    }

    @Test
    void testReleasedVersionsTrustOnlyTheirPublishedKeys() {
        TokenVerifier verifier = TrustedKeysFactory.create(RELEASED, ownSigner, properties(null))

        assert verifier.verify(tokenFrom(ownSigner)).subject == "alice"
        assert trustedKeysOf(verifier).productionKeys == null
    }

    @Test
    void testPullRequestAndLocalVersionsAlsoTrustProductionKeys() {
        [PULL_REQUEST, [:]].each { Map<String, String> environment ->
            assert trustedKeysOf(TrustedKeysFactory.create(environment, ownSigner, properties(null))).productionKeys instanceof HttpJwksSource
        }
    }

    @Test
    void testLegacyTokensAreAcceptedOnlyWhileASigningKeyIsConfigured() {
        assert TrustedKeysFactory.create(RELEASED, ownSigner, properties(SIGNING_KEY)).acceptsLegacyTokens()
        assert TrustedKeysFactory.create(RELEASED, ownSigner, properties(SIGNING_KEY)).verify(legacyToken()).subject == "alice"
        assert !TrustedKeysFactory.create(RELEASED, ownSigner, properties(null)).acceptsLegacyTokens()
        assert !TrustedKeysFactory.create(RELEASED, ownSigner, { throw new NullPointerException() } as PropertiesProvider).acceptsLegacyTokens()
    }

    private JwksSource productionKeys() {
        String json = new Gson().toJson([keys: productionSigner.publishedKeys().collect { Jwks.toJwk(it) }])
        return { json } as JwksSource
    }

    private static String tokenFrom(TokenSigner signer) {
        return new AccessTokenMinter(tokenSigner: signer).accessToken(new User(id: "1", username: "alice"), null)
    }

    private static String legacyToken() {
        return Jwts.builder()
                .subject("alice")
                .issuer("https://trevorism.com")
                .expiration(Date.from(Instant.now().plusSeconds(60)))
                .claims([role: "user"])
                .signWith(Keys.hmacShaKeyFor(Decoders.BASE64.decode(SIGNING_KEY)))
                .compact()
    }

    private static PropertiesProvider properties(String signingKey) {
        return [getProperty: { String key -> key == "signingKey" ? signingKey : null }] as PropertiesProvider
    }

    private static TrustedKeysSource trustedKeysOf(TokenVerifier verifier) {
        return verifier.@keyCache.@source as TrustedKeysSource
    }
}
