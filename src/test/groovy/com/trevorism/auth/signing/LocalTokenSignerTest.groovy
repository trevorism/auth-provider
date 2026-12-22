package com.trevorism.auth.signing

import io.jsonwebtoken.Jws
import io.jsonwebtoken.Claims
import io.jsonwebtoken.Jwts
import org.junit.jupiter.api.Test

class LocalTokenSignerTest {

    @Test
    void testTokenVerifiesWithThePublishedKeyAndCarriesTheJoseHeader() {
        LocalTokenSigner signer = new LocalTokenSigner()
        SigningKey published = signer.publishedKeys().first()

        Jws<Claims> jws = Jwts.parser().verifyWith(published.publicKey).build().parseSignedClaims(signer.sign([sub: "alice", role: "user"]))

        assert jws.header.algorithm == "RS256"
        assert jws.header.type == "at+jwt"
        assert jws.header.keyId == published.kid
        assert jws.payload.subject == "alice"
        assert jws.payload.get("role") == "user"
    }

    @Test
    void testEachLocalSignerHasItsOwnKey() {
        assert new LocalTokenSigner().publishedKeys().first().kid != new LocalTokenSigner().publishedKeys().first().kid
    }

    @Test
    void testRefreshKeepsTheSameKey() {
        LocalTokenSigner signer = new LocalTokenSigner()
        String kid = signer.publishedKeys().first().kid

        signer.refresh()

        assert signer.publishedKeys().first().kid == kid
    }
}
