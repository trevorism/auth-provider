package com.trevorism.auth.service

import com.trevorism.auth.model.SaltedPassword
import groovy.transform.TypeChecked
import io.jsonwebtoken.io.Decoders
import io.jsonwebtoken.io.Encoders

import javax.crypto.SecretKeyFactory
import javax.crypto.spec.PBEKeySpec
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.regex.Pattern

@TypeChecked
class HashUtils {

    private static final String HASHING_ALGORITHM = "SHA-512"
    public static final String SHA1_PRNG = "SHA1PRNG"
    static final String PBKDF2_SCHEME = "pbkdf2_sha512"
    static final int PBKDF2_ITERATIONS = 210_000
    private static final String CURRENT_HASH_PREFIX = "${PBKDF2_SCHEME}\$${PBKDF2_ITERATIONS}\$"
    private static final String PBKDF2_ALGORITHM = "PBKDF2WithHmacSHA512"
    private static final int PBKDF2_KEY_BITS = 256
    private static final int RAW_SECRET_BYTES = 24
    private static final Pattern GENERATED_SECRET = ~/[A-Za-z0-9_-]{32,}/
    private static final SecureRandom secureRandom = new SecureRandom()

    private static byte [] createSalt() {
        SecureRandom sr = SecureRandom.getInstance(SHA1_PRNG)
        byte[] salt = new byte[16]
        sr.nextBytes(salt)
        return salt
    }

    static SaltedPassword createPasswordAndSalt(String rawPassword) {
        byte[] saltBytes = createSalt()
        byte[] hashed = pbkdf2(rawPassword, saltBytes, PBKDF2_ITERATIONS, PBKDF2_KEY_BITS)
        new SaltedPassword(Encoders.BASE64.encode(saltBytes), "${CURRENT_HASH_PREFIX}${Encoders.BASE64.encode(hashed)}")
    }

    static boolean needsRehash(SaltedPassword saltedPassword) {
        return !saltedPassword.password.startsWith(CURRENT_HASH_PREFIX)
    }

    static SaltedPassword hashAppSecret(String rawSecret) {
        if (!isGeneratedSecret(rawSecret)) {
            return createPasswordAndSalt(rawSecret)
        }
        byte[] saltBytes = createSalt()
        return new SaltedPassword(Encoders.BASE64.encode(saltBytes), Encoders.BASE64.encode(sha512(saltBytes, rawSecret)))
    }

    static boolean appSecretNeedsRehash(SaltedPassword saltedPassword, String rawSecret) {
        return isGeneratedSecret(rawSecret) ? isPbkdf2(saltedPassword) : needsRehash(saltedPassword)
    }

    static String generateRawSecret() {
        byte[] secret = new byte[RAW_SECRET_BYTES]
        secureRandom.nextBytes(secret)
        return Base64.getUrlEncoder().withoutPadding().encodeToString(secret)
    }

    static boolean validatePasswordsMatch(SaltedPassword saltedPassword, String rawPassword) {
        byte[] salt = Decoders.BASE64.decode(saltedPassword.salt)
        if (isPbkdf2(saltedPassword)) {
            return matchesPbkdf2(saltedPassword.password, salt, rawPassword)
        }
        String hashed = Encoders.BASE64.encode(sha512(salt, rawPassword))
        return MessageDigest.isEqual(hashed.getBytes(StandardCharsets.UTF_8), saltedPassword.password.getBytes(StandardCharsets.UTF_8))
    }

    static boolean isExpired(Date dateExpired){
        dateExpired.before(new Date())
    }

    private static boolean isGeneratedSecret(String rawSecret) {
        return rawSecret ==~ GENERATED_SECRET
    }

    private static boolean isPbkdf2(SaltedPassword saltedPassword) {
        return saltedPassword.password.startsWith("${PBKDF2_SCHEME}\$")
    }

    private static boolean matchesPbkdf2(String encodedPassword, byte[] salt, String rawPassword) {
        String[] parts = encodedPassword.split('\\$')
        if (parts.length != 3 || !parts[1].isInteger()) {
            return false
        }
        byte[] expected = Decoders.BASE64.decode(parts[2])
        return MessageDigest.isEqual(pbkdf2(rawPassword, salt, parts[1] as int, expected.length * 8), expected)
    }

    private static byte[] pbkdf2(String rawPassword, byte[] salt, int iterations, int keyBits) {
        PBEKeySpec spec = new PBEKeySpec(rawPassword.toCharArray(), salt, iterations, keyBits)
        try {
            return SecretKeyFactory.getInstance(PBKDF2_ALGORITHM).generateSecret(spec).encoded
        } finally {
            spec.clearPassword()
        }
    }

    private static byte[] sha512(byte[] salt, String rawPassword) {
        MessageDigest md = MessageDigest.getInstance(HASHING_ALGORITHM)
        md.update(salt)
        return md.digest(rawPassword.getBytes(StandardCharsets.UTF_8))
    }
}
