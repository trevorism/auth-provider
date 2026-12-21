package com.trevorism.auth.signing

import org.junit.jupiter.api.Test

import java.security.KeyFactory
import java.security.interfaces.RSAPublicKey
import java.security.spec.RSAPublicKeySpec
import java.time.Instant

class JwksTest {

    static final String RFC_7638_MODULUS = "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw"
    static final String RFC_7638_EXPONENT = "AQAB"
    static final String RFC_7638_THUMBPRINT = "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"

    @Test
    void testThumbprintMatchesTheRfc7638Example() {
        assert Jwks.thumbprint(rfcExampleKey()) == RFC_7638_THUMBPRINT
    }

    @Test
    void testJwkCarriesUnpaddedComponentsAndPinsTheAlgorithm() {
        Map<String, String> jwk = Jwks.toJwk(SigningKey.of("v1", Instant.EPOCH, rfcExampleKey()))

        assert jwk == [kty: "RSA", use: "sig", alg: "RS256", kid: RFC_7638_THUMBPRINT, n: RFC_7638_MODULUS, e: RFC_7638_EXPONENT]
    }

    static RSAPublicKey rfcExampleKey() {
        BigInteger modulus = new BigInteger(1, Base64.urlDecoder.decode(RFC_7638_MODULUS))
        BigInteger exponent = new BigInteger(1, Base64.urlDecoder.decode(RFC_7638_EXPONENT))
        return KeyFactory.getInstance("RSA").generatePublic(new RSAPublicKeySpec(modulus, exponent)) as RSAPublicKey
    }
}
