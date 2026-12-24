package com.trevorism.auth.service

import com.trevorism.auth.model.SaltedPassword
import org.junit.jupiter.api.Test

import java.time.Instant

class HashUtilsTest {

    @Test
    void testGenerateAndValidatePassword() {
        SaltedPassword saltedPassword = HashUtils.createPasswordAndSalt("test")
        assert saltedPassword.salt
        assert saltedPassword.password.startsWith("pbkdf2_sha512\$210000\$")

        assert HashUtils.validatePasswordsMatch(saltedPassword, "test")
        assert !HashUtils.validatePasswordsMatch(saltedPassword, "test1")
    }

    @Test
    void testOnlyCurrentPbkdf2HashesSkipRehashing() {
        assert !HashUtils.needsRehash(HashUtils.createPasswordAndSalt("test"))
        assert HashUtils.needsRehash(new SaltedPassword("AAECAwQFBgcICQoLDA0ODw==", "ggepGvaG0ugxaw2Am2rfVOoOWZECiLafUOQ9+9OZNDRiktz5EtHvoBrZaH43CaHrqsuJ5a2X5NMLWIl8uFJRdw=="))
        assert HashUtils.needsRehash(new SaltedPassword("AAECAwQFBgcICQoLDA0ODw==", "pbkdf2_sha512\$1000\$AAAA"))
    }


    @Test
    void testLegacyStoredHashStillValidates() {
        SaltedPassword legacy = new SaltedPassword("AAECAwQFBgcICQoLDA0ODw==",
                "ggepGvaG0ugxaw2Am2rfVOoOWZECiLafUOQ9+9OZNDRiktz5EtHvoBrZaH43CaHrqsuJ5a2X5NMLWIl8uFJRdw==")

        assert HashUtils.validatePasswordsMatch(legacy, "correct horse")
        assert !HashUtils.validatePasswordsMatch(legacy, "correct horse battery")
    }


    @Test
    void testMalformedPbkdf2PasswordDoesNotMatch() {
        SaltedPassword malformed = new SaltedPassword("AAECAwQFBgcICQoLDA0ODw==", "pbkdf2_sha512\$many\$AAAA")
        assert !HashUtils.validatePasswordsMatch(malformed, "test")
    }

    @Test
    void testGenerateRawSecret() {
        String secret = HashUtils.generateRawSecret()

        assert secret ==~ /[A-Za-z0-9_-]{32}/
        assert secret != HashUtils.generateRawSecret()
    }

    @Test
    void testGeneratedAppSecretsAreStoredAsASaltedDigest() {
        String secret = HashUtils.generateRawSecret()
        SaltedPassword digest = HashUtils.hashAppSecret(secret)

        assert !digest.password.startsWith("pbkdf2_sha512")
        assert HashUtils.validatePasswordsMatch(digest, secret)
        assert !HashUtils.validatePasswordsMatch(digest, HashUtils.generateRawSecret())
        assert !HashUtils.appSecretNeedsRehash(digest, secret)
    }

    @Test
    void testGeneratedAppSecretsStoredWithPbkdf2AreRehashed() {
        String secret = HashUtils.generateRawSecret()

        assert HashUtils.appSecretNeedsRehash(HashUtils.createPasswordAndSalt(secret), secret)
    }

    @Test
    void testShortAppSecretsKeepPbkdf2() {
        String shortSecret = "3f2a9c1b7e4d5a6b9c0d"
        SaltedPassword hashed = HashUtils.hashAppSecret(shortSecret)

        assert hashed.password.startsWith("pbkdf2_sha512\$210000\$")
        assert HashUtils.validatePasswordsMatch(hashed, shortSecret)
        assert !HashUtils.appSecretNeedsRehash(hashed, shortSecret)
    }

    @Test
    void testShortAppSecretsStoredAsALegacyDigestAreRehashed() {
        SaltedPassword legacy = new SaltedPassword("AAECAwQFBgcICQoLDA0ODw==",
                "ggepGvaG0ugxaw2Am2rfVOoOWZECiLafUOQ9+9OZNDRiktz5EtHvoBrZaH43CaHrqsuJ5a2X5NMLWIl8uFJRdw==")

        assert HashUtils.appSecretNeedsRehash(legacy, "correct horse")
    }

    @Test
    void testIsExpired() {
        Date after = Date.from(Instant.now().plusSeconds(10))
        Date before = Date.from(Instant.now().plusSeconds(-10))

        assert HashUtils.isExpired(before)
        assert !HashUtils.isExpired(after)
    }
}
