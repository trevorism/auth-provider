package com.trevorism.auth.service.oauth

import com.trevorism.auth.errors.AuthException
import com.trevorism.auth.model.Oauth2Tokens
import com.trevorism.http.HttpClient
import io.jsonwebtoken.Claims
import io.jsonwebtoken.Jws
import io.jsonwebtoken.Jwts
import org.junit.jupiter.api.Test

import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.interfaces.RSAPublicKey

import static org.junit.jupiter.api.Assertions.assertThrows

class Oauth2ParserBaseTest {

    private static final String ISSUER = "https://issuer.example"
    private static final String CLIENT_ID = "client-id"

    @Test
    void testParse() {
        TestOauth2ParserBase parser = new TestOauth2ParserBase([get : {url -> "{ \"keys\":[]}"}] as HttpClient)
        assertThrows(AuthException, () -> parser.parse(new Oauth2Tokens([idToken:"eyJ6aXAiOiJHWklQI.fake.token"])))
    }

    @Test
    void testParseAcceptsTokenSignedByTheMatchingJwksKey() {
        KeyPair signingKeys = generateRsaKeyPair()
        String jwks = jwksOf(["other-key": generateRsaKeyPair().public as RSAPublicKey, "signing-key": signingKeys.public as RSAPublicKey])
        TestOauth2ParserBase parser = new TestOauth2ParserBase([get: { url -> jwks }] as HttpClient, ISSUER, CLIENT_ID)

        Jws<Claims> claims = parser.parse(new Oauth2Tokens([idToken: idTokenSignedBy(signingKeys, "signing-key")]))

        assert claims.payload.subject == "user-1"
    }

    @Test
    void testParseRejectsTokenSignedByAnotherKeyWithTheSameKid() {
        String jwks = jwksOf(["signing-key": generateRsaKeyPair().public as RSAPublicKey])
        TestOauth2ParserBase parser = new TestOauth2ParserBase([get: { url -> jwks }] as HttpClient, ISSUER, CLIENT_ID)

        assertThrows(AuthException, () -> parser.parse(new Oauth2Tokens([idToken: idTokenSignedBy(generateRsaKeyPair(), "signing-key")])))
    }

    private static KeyPair generateRsaKeyPair() {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA")
        generator.initialize(2048)
        return generator.generateKeyPair()
    }

    private static String jwksOf(Map<String, RSAPublicKey> keysByKid) {
        String keys = keysByKid.collect { String kid, RSAPublicKey key ->
            """{"kty":"RSA","kid":"${kid}","n":"${base64Url(key.modulus)}","e":"${base64Url(key.publicExponent)}"}"""
        }.join(",")
        return """{"keys":[${keys}]}"""
    }

    private static String base64Url(BigInteger value) {
        byte[] bytes = value.toByteArray()
        byte[] unsigned = bytes[0] == (byte) 0 ? Arrays.copyOfRange(bytes, 1, bytes.length) : bytes
        return Base64.urlEncoder.withoutPadding().encodeToString(unsigned)
    }

    private static String idTokenSignedBy(KeyPair keys, String kid) {
        return Jwts.builder()
                .header().keyId(kid).and()
                .issuer(ISSUER)
                .audience().add(CLIENT_ID).and()
                .subject("user-1")
                .issuedAt(new Date())
                .expiration(new Date(System.currentTimeMillis() + 60_000))
                .signWith(keys.private)
                .compact()
    }
}

class TestOauth2ParserBase extends Oauth2ParserBase{

    private final String issuer
    private final String clientId

    TestOauth2ParserBase(HttpClient httpClient) {
        this(httpClient, null, null)
    }

    TestOauth2ParserBase(HttpClient httpClient, String issuer, String clientId) {
        super(httpClient)
        this.issuer = issuer
        this.clientId = clientId
    }

    @Override
    String getCertUrl() {
        return null
    }

    @Override
    String getIssuer() {
        return issuer
    }

    @Override
    String getClientId() {
        return clientId
    }
}
