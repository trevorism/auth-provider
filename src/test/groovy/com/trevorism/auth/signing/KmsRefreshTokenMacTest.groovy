package com.trevorism.auth.signing

import org.junit.jupiter.api.Test

import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.security.interfaces.RSAPublicKey
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.ZoneId
import java.time.ZoneOffset
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

import static org.junit.jupiter.api.Assertions.assertThrows

class KmsRefreshTokenMacTest {

    static final Instant NOW = Instant.parse("2026-12-22T12:00:00Z")
    static final String PREFIX = KmsRefreshTokenMac.REFRESH_TOKEN_KEY + "/cryptoKeyVersions/"
    static final byte[] INPUT = "header.claims".getBytes(StandardCharsets.US_ASCII)

    @Test
    void testSignsWithTheNewestVersionPublishedForAnHour() {
        FakeMacKms kms = new FakeMacKms([(PREFIX + "1"): NOW.minus(Duration.ofDays(30)), (PREFIX + "2"): NOW.minus(Duration.ofMinutes(61)), (PREFIX + "3"): NOW.minus(Duration.ofMinutes(10))])
        KmsRefreshTokenMac refreshTokenMac = new KmsRefreshTokenMac(kms, Clock.fixed(NOW, ZoneOffset.UTC))

        assert refreshTokenMac.activeKeyId() == "2"
        refreshTokenMac.sign("2", INPUT)
        assert kms.signedWith == [PREFIX + "2"]
    }

    @Test
    void testALoneNewVersionSignsAtOnce() {
        assert KmsRefreshTokenMac.activeKeyId(["3": NOW.minus(Duration.ofMinutes(1))], NOW) == "3"
    }

    @Test
    void testNoEnabledVersionsRefusesToSign() {
        KmsRefreshTokenMac refreshTokenMac = new KmsRefreshTokenMac(new FakeMacKms([:]), Clock.fixed(NOW, ZoneOffset.UTC))
        assertThrows(SigningException, () -> refreshTokenMac.activeKeyId())
    }

    @Test
    void testVerifiesAMacFromAnEnabledVersion() {
        FakeMacKms kms = new FakeMacKms([(PREFIX + "1"): NOW.minus(Duration.ofDays(2))])
        KmsRefreshTokenMac refreshTokenMac = new KmsRefreshTokenMac(kms, Clock.fixed(NOW, ZoneOffset.UTC))

        byte[] mac = refreshTokenMac.sign("1", INPUT)

        assert refreshTokenMac.verifies("1", INPUT, mac)
        assert !refreshTokenMac.verifies("1", "other".bytes, mac)
        assert kms.verifiedWith == [PREFIX + "1", PREFIX + "1"]
    }

    @Test
    void testKeyIdsThatAreNotVersionNumbersNeverReachKms() {
        FakeMacKms kms = new FakeMacKms([(PREFIX + "1"): NOW.minus(Duration.ofDays(2))])
        KmsRefreshTokenMac refreshTokenMac = new KmsRefreshTokenMac(kms, Clock.fixed(NOW, ZoneOffset.UTC))

        ["0", "01", "-1", "1a", "abc", "1/../2", "../../access-token/cryptoKeyVersions/1", "12345678901", "", null].each { String keyId ->
            assert !refreshTokenMac.verifies(keyId, INPUT, new byte[32])
        }
        assert kms.verifiedWith.isEmpty()
        assertThrows(SigningException, () -> refreshTokenMac.sign("../1", INPUT))
    }

    @Test
    void testOnlyVersionNumbersAreKeyIds() {
        ["1", "7", "10", "1234567890"].each { assert KmsRefreshTokenMac.isKeyId(it) }
        ["0", "01", "-1", "1a", "12345678901", "", null].each { assert !KmsRefreshTokenMac.isKeyId(it) }
    }

    @Test
    void testKeyIdsOfVersionsThatAreNotEnabledNeverReachKms() {
        FakeMacKms kms = new FakeMacKms([(PREFIX + "1"): NOW.minus(Duration.ofDays(2))])
        KmsRefreshTokenMac refreshTokenMac = new KmsRefreshTokenMac(kms, Clock.fixed(NOW, ZoneOffset.UTC))

        assert !refreshTokenMac.verifies("2", INPUT, kms.mac(INPUT))
        assert kms.verifiedWith.isEmpty()
    }

    @Test
    void testBackgroundRefreshReloadsVersionsOlderThanFiveMinutes() {
        FakeMacKms kms = new FakeMacKms([(PREFIX + "1"): NOW.minus(Duration.ofDays(2))])
        MutableClock clock = new MutableClock(NOW)
        KmsRefreshTokenMac refreshTokenMac = new KmsRefreshTokenMac(kms, clock)

        refreshTokenMac.refresh()
        clock.now = NOW.plus(KmsTokenSigner.REFRESH_INTERVAL)
        refreshTokenMac.refresh()
        assert kms.listCalls == 1

        clock.now = NOW.plus(KmsTokenSigner.REFRESH_INTERVAL).plusSeconds(1)
        refreshTokenMac.refresh()
        assert kms.listCalls == 2
    }

    @Test
    void testRequestsUseVersionsUpToAnHourOldWithoutCallingKms() {
        FakeMacKms kms = new FakeMacKms([(PREFIX + "1"): NOW.minus(Duration.ofDays(2))])
        MutableClock clock = new MutableClock(NOW)
        KmsRefreshTokenMac refreshTokenMac = new KmsRefreshTokenMac(kms, clock)
        refreshTokenMac.refresh()
        kms.listingFails = true

        clock.now = NOW.plus(KmsTokenSigner.MAX_STALENESS)
        assert refreshTokenMac.activeKeyId() == "1"
        assert refreshTokenMac.verifies("1", INPUT, kms.mac(INPUT))
        assert kms.listCalls == 1

        clock.now = NOW.plus(KmsTokenSigner.MAX_STALENESS).plusSeconds(1)
        assertThrows(SigningException, () -> refreshTokenMac.activeKeyId())
    }

    @Test
    void testRequestsDoNotWaitForASlowBackgroundRefresh() {
        FakeMacKms kms = new FakeMacKms([(PREFIX + "1"): NOW.minus(Duration.ofDays(2))])
        MutableClock clock = new MutableClock(NOW)
        KmsRefreshTokenMac refreshTokenMac = new KmsRefreshTokenMac(kms, clock)
        refreshTokenMac.refresh()
        clock.now = NOW.plus(Duration.ofMinutes(10))
        kms.listing = new CountDownLatch(1)

        Thread refresher = Thread.start { refreshTokenMac.refresh() }
        try {
            while (kms.listCalls < 2) {
                Thread.sleep(5)
            }
            assert CompletableFuture.supplyAsync { refreshTokenMac.activeKeyId() }.get(2, TimeUnit.SECONDS) == "1"
        } finally {
            kms.listing.countDown()
            refresher.join()
        }
    }

    @Test
    void testFailedRefreshIsLoggedAndKeepsTheLastVersions() {
        FakeMacKms kms = new FakeMacKms([(PREFIX + "1"): NOW.minus(Duration.ofDays(2))])
        MutableClock clock = new MutableClock(NOW)
        KmsRefreshTokenMac refreshTokenMac = new KmsRefreshTokenMac(kms, clock)
        refreshTokenMac.refresh()
        kms.listingFails = true

        clock.now = NOW.plus(Duration.ofMinutes(10))
        refreshTokenMac.refresh()

        assert kms.listCalls == 2
        assert refreshTokenMac.activeKeyId() == "1"
    }

    @Test
    void testKmsIsNotRetriedForThirtySecondsAfterAFailure() {
        FakeMacKms kms = new FakeMacKms([(PREFIX + "1"): NOW.minus(Duration.ofDays(2))])
        kms.listingFails = true
        MutableClock clock = new MutableClock(NOW)
        KmsRefreshTokenMac refreshTokenMac = new KmsRefreshTokenMac(kms, clock)

        assertThrows(SigningException, () -> refreshTokenMac.activeKeyId())
        kms.listingFails = false
        clock.now = NOW.plus(KmsTokenSigner.FAILURE_BACKOFF)
        SigningException backedOff = assertThrows(SigningException, () -> refreshTokenMac.activeKeyId())
        assert backedOff.message.startsWith("Not retrying KMS")
        assert kms.listCalls == 1

        clock.now = NOW.plus(KmsTokenSigner.FAILURE_BACKOFF).plusSeconds(1)
        assert refreshTokenMac.activeKeyId() == "1"
        assert kms.listCalls == 2
    }

    @Test
    void testAVersionOfAnotherKeyIsRefused() {
        KmsRefreshTokenMac refreshTokenMac = new KmsRefreshTokenMac(new FakeMacKms([(KmsTokenSigner.ACCESS_TOKEN_KEY + "/cryptoKeyVersions/1"): NOW]), Clock.fixed(NOW, ZoneOffset.UTC))
        assertThrows(SigningException, () -> refreshTokenMac.activeKeyId())
    }

    static class MutableClock extends Clock {
        Instant now

        MutableClock(Instant now) {
            this.now = now
        }

        @Override
        ZoneId getZone() {
            return ZoneOffset.UTC
        }

        @Override
        Clock withZone(ZoneId zone) {
            return this
        }

        @Override
        Instant instant() {
            return now
        }
    }

    static class FakeMacKms implements KmsClient {
        final Map<String, Instant> versions
        final List<String> signedWith = []
        final List<String> verifiedWith = []
        volatile int listCalls = 0
        volatile CountDownLatch listing
        boolean listingFails = false
        private final SecretKeySpec key = new SecretKeySpec(new byte[32], "HmacSHA256")

        FakeMacKms(Map<String, Instant> versions) {
            this.versions = versions
        }

        byte[] mac(byte[] data) {
            Mac mac = Mac.getInstance("HmacSHA256")
            mac.init(key)
            return mac.doFinal(data)
        }

        @Override
        Map<String, Instant> listEnabledVersions(String cryptoKeyName) {
            assert cryptoKeyName == KmsRefreshTokenMac.REFRESH_TOKEN_KEY
            listCalls++
            listing?.await()
            if (listingFails) {
                throw new IOException("KMS call GET failed with 503")
            }
            return versions
        }

        @Override
        RSAPublicKey getPublicKey(String versionName) {
            throw new UnsupportedOperationException()
        }

        @Override
        byte[] asymmetricSign(String versionName, byte[] sha256Digest) {
            throw new UnsupportedOperationException()
        }

        @Override
        byte[] macSign(String versionName, byte[] data) {
            signedWith << versionName
            return mac(data)
        }

        @Override
        boolean macVerify(String versionName, byte[] data, byte[] presentedMac) {
            verifiedWith << versionName
            return MessageDigest.isEqual(mac(data), presentedMac)
        }
    }
}
