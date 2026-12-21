package com.trevorism.auth.signing

import com.google.gson.Gson

import java.nio.charset.StandardCharsets
import java.security.Signature
import java.security.interfaces.RSAPublicKey

class RsaJws {

    static final String ALGORITHM = "RS256"
    static final String ACCESS_TOKEN_TYPE = "at+jwt"
    static final String JAVA_ALGORITHM = "SHA256withRSA"

    private static final Gson gson = new Gson()

    static String compact(Map<String, Object> claims, SigningKey signingKey, Closure<byte[]> signSigningInput) {
        Map<String, String> header = [alg: ALGORITHM, typ: ACCESS_TOKEN_TYPE, kid: signingKey.kid]
        String signingInput = encode(gson.toJson(header).getBytes(StandardCharsets.UTF_8)) + "." + encode(gson.toJson(claims).getBytes(StandardCharsets.UTF_8))
        byte[] signingInputBytes = signingInput.getBytes(StandardCharsets.US_ASCII)
        byte[] signature = signSigningInput(signingInputBytes)
        if (!verifies(signingInputBytes, signature, signingKey.publicKey)) {
            throw new SigningException("Signature from key version ${signingKey.version} does not verify against its published public key")
        }
        return signingInput + "." + encode(signature)
    }

    static String encode(byte[] bytes) {
        return Base64.urlEncoder.withoutPadding().encodeToString(bytes)
    }

    private static boolean verifies(byte[] signingInput, byte[] signature, RSAPublicKey publicKey) {
        Signature verifier = Signature.getInstance(JAVA_ALGORITHM)
        verifier.initVerify(publicKey)
        verifier.update(signingInput)
        return verifier.verify(signature)
    }
}
