package com.trevorism.auth.signing

import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.interfaces.RSAPublicKey
import java.time.Instant

class LocalTokenSigner implements TokenSigner {

    static final String LOCAL_VERSION = "local"

    private final KeyPair keyPair
    private final SigningKey signingKey

    LocalTokenSigner() {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA")
        generator.initialize(2048)
        keyPair = generator.generateKeyPair()
        signingKey = SigningKey.of(LOCAL_VERSION, Instant.now(), keyPair.public as RSAPublicKey)
    }

    @Override
    List<SigningKey> publishedKeys() {
        return [signingKey]
    }

    @Override
    void refresh() {
    }

    @Override
    String sign(Map<String, Object> claims) {
        return RsaJws.compact(claims, signingKey) { byte[] signingInput ->
            Signature signer = Signature.getInstance(RsaJws.JAVA_ALGORITHM)
            signer.initSign(keyPair.private)
            signer.update(signingInput)
            signer.sign()
        }
    }
}
