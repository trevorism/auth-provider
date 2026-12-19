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
    void testIsExpired() {
        Date after = Date.from(Instant.now().plusSeconds(10))
        Date before = Date.from(Instant.now().plusSeconds(-10))

        assert HashUtils.isExpired(before)
        assert !HashUtils.isExpired(after)
    }
}
