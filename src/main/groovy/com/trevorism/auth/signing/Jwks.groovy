package com.trevorism.auth.signing

import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.security.interfaces.RSAPublicKey

class Jwks {

    static Map<String, String> toJwk(SigningKey signingKey) {
        return [
                kty: "RSA",
                use: "sig",
                alg: RsaJws.ALGORITHM,
                kid: signingKey.kid,
                n  : base64Url(signingKey.publicKey.modulus),
                e  : base64Url(signingKey.publicKey.publicExponent)
        ]
    }

    static String thumbprint(RSAPublicKey publicKey) {
        String canonicalJwk = "{\"e\":\"${base64Url(publicKey.publicExponent)}\",\"kty\":\"RSA\",\"n\":\"${base64Url(publicKey.modulus)}\"}"
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(canonicalJwk.getBytes(StandardCharsets.UTF_8))
        return RsaJws.encode(digest)
    }

    private static String base64Url(BigInteger value) {
        byte[] bytes = value.toByteArray()
        if (bytes.length > 1 && bytes[0] == 0) {
            bytes = Arrays.copyOfRange(bytes, 1, bytes.length)
        }
        return RsaJws.encode(bytes)
    }
}
