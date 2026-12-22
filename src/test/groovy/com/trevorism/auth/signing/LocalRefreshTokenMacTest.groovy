package com.trevorism.auth.signing

import org.junit.jupiter.api.Test

import java.nio.charset.StandardCharsets

import static org.junit.jupiter.api.Assertions.assertThrows

class LocalRefreshTokenMacTest {

    static final byte[] INPUT = "header.claims".getBytes(StandardCharsets.US_ASCII)

    @Test
    void testVerifiesItsOwnMac() {
        LocalRefreshTokenMac refreshTokenMac = new LocalRefreshTokenMac()
        byte[] mac = refreshTokenMac.sign(refreshTokenMac.activeKeyId(), INPUT)

        assert mac.length == 32
        assert refreshTokenMac.verifies(LocalRefreshTokenMac.LOCAL_KEY_ID, INPUT, mac)
        assert !refreshTokenMac.verifies(LocalRefreshTokenMac.LOCAL_KEY_ID, "other".bytes, mac)
    }

    @Test
    void testRefusesAnotherInstancesMac() {
        byte[] mac = new LocalRefreshTokenMac().sign(LocalRefreshTokenMac.LOCAL_KEY_ID, INPUT)
        assert !new LocalRefreshTokenMac().verifies(LocalRefreshTokenMac.LOCAL_KEY_ID, INPUT, mac)
    }

    @Test
    void testRefusesOtherKeyIds() {
        LocalRefreshTokenMac refreshTokenMac = new LocalRefreshTokenMac()
        byte[] mac = refreshTokenMac.sign(LocalRefreshTokenMac.LOCAL_KEY_ID, INPUT)

        assert !refreshTokenMac.verifies("1", INPUT, mac)
        assertThrows(SigningException, () -> refreshTokenMac.sign("1", INPUT))
    }
}
