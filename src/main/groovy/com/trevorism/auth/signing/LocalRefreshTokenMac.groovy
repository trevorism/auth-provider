package com.trevorism.auth.signing

import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import java.security.MessageDigest
import java.security.SecureRandom

class LocalRefreshTokenMac implements RefreshTokenMac {

    static final String LOCAL_KEY_ID = "local"
    static final String JAVA_ALGORITHM = "HmacSHA256"

    private final SecretKeySpec key

    LocalRefreshTokenMac() {
        byte[] keyBytes = new byte[32]
        new SecureRandom().nextBytes(keyBytes)
        key = new SecretKeySpec(keyBytes, JAVA_ALGORITHM)
    }

    @Override
    void refresh() {
    }

    @Override
    String activeKeyId() {
        return LOCAL_KEY_ID
    }

    @Override
    byte[] sign(String keyId, byte[] signingInput) {
        if (keyId != LOCAL_KEY_ID) {
            throw new SigningException("No local refresh token key ${keyId}")
        }
        Mac mac = Mac.getInstance(JAVA_ALGORITHM)
        mac.init(key)
        return mac.doFinal(signingInput)
    }

    @Override
    boolean verifies(String keyId, byte[] signingInput, byte[] mac) {
        return keyId == LOCAL_KEY_ID && MessageDigest.isEqual(sign(keyId, signingInput), mac)
    }
}
