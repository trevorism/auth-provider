package com.trevorism.auth.signing

import io.jsonwebtoken.Jwts
import io.jsonwebtoken.security.SignatureException
import org.junit.jupiter.api.Test

import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.interfaces.RSAPublicKey
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.ZoneOffset
import java.util.concurrent.Callable
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.Future
import java.util.concurrent.atomic.AtomicInteger

import static org.junit.jupiter.api.Assertions.assertThrows

class KmsTokenSignerTest {

    static final Instant NOW = Instant.parse("2026-12-21T12:00:00Z")
    static final String VERSION_1 = "${KmsTokenSigner.ACCESS_TOKEN_KEY}/cryptoKeyVersions/1"
    static final String VERSION_2 = "${KmsTokenSigner.ACCESS_TOKEN_KEY}/cryptoKeyVersions/2"

    @Test
    void testSignsWithTheOlderVersionWhileTheNewestIsStillBeingPublished() {
        FakeKms kms = new FakeKms([(VERSION_1): NOW - Duration.ofDays(90), (VERSION_2): NOW - Duration.ofMinutes(10)])
        KmsTokenSigner signer = new KmsTokenSigner(kms, fixedClock(NOW))

        String token = signer.sign([sub: "alice"])

        assert kms.signedWith == [VERSION_1]
        assert verifiesWith(token, kms.publicKeys[VERSION_1])
        assert signer.publishedKeys()*.version.toSet() == [VERSION_1, VERSION_2].toSet()
    }

    @Test
    void testSignsWithTheNewestVersionOnceItHasBeenPublishedForTheDelay() {
        FakeKms kms = new FakeKms([(VERSION_1): NOW - Duration.ofDays(90), (VERSION_2): NOW - KmsTokenSigner.PUBLICATION_DELAY])
        KmsTokenSigner signer = new KmsTokenSigner(kms, fixedClock(NOW))

        signer.sign([sub: "alice"])

        assert kms.signedWith == [VERSION_2]
    }

    @Test
    void testALoneNewVersionSignsImmediately() {
        FakeKms kms = new FakeKms([(VERSION_2): NOW - Duration.ofSeconds(5)])

        new KmsTokenSigner(kms, fixedClock(NOW)).sign([sub: "alice"])

        assert kms.signedWith == [VERSION_2]
    }

    @Test
    void testTokenCarriesTheThumbprintOfTheSigningVersion() {
        FakeKms kms = new FakeKms([(VERSION_1): NOW - Duration.ofDays(1)])

        String token = new KmsTokenSigner(kms, fixedClock(NOW)).sign([sub: "alice"])

        assert Jwts.parser().verifyWith(kms.publicKeys[VERSION_1]).build().parseSignedClaims(token).header.keyId == Jwks.thumbprint(kms.publicKeys[VERSION_1])
    }

    @Test
    void testRequestsServeLoadedKeysWithoutCallingKmsUntilTheyExceedTheMaximumStaleness() {
        FakeKms kms = new FakeKms([(VERSION_1): NOW - Duration.ofDays(1)])
        MutableClock clock = new MutableClock(NOW)
        KmsTokenSigner signer = new KmsTokenSigner(kms, clock)

        signer.publishedKeys()
        clock.now = NOW + KmsTokenSigner.MAX_STALENESS
        signer.publishedKeys()
        assert kms.listCalls == 1

        clock.now = NOW + KmsTokenSigner.MAX_STALENESS + Duration.ofSeconds(1)
        signer.publishedKeys()
        assert kms.listCalls == 2
    }

    @Test
    void testConcurrentRequestsOnAColdInstanceShareOneKmsLoad() {
        FakeKms kms = new FakeKms([(VERSION_1): NOW - Duration.ofDays(1)])
        kms.listingDelay = Duration.ofMillis(200)
        KmsTokenSigner signer = new KmsTokenSigner(kms, fixedClock(NOW))
        ExecutorService executor = Executors.newFixedThreadPool(8)
        CountDownLatch start = new CountDownLatch(1)

        List<Future<List<SigningKey>>> results = (1..8).collect {
            executor.submit({ start.await(); signer.publishedKeys() } as Callable<List<SigningKey>>)
        }
        start.countDown()

        assert results.every { it.get()*.version == [VERSION_1] }
        assert kms.listCalls == 1
        executor.shutdown()
    }

    @Test
    void testRefreshReloadsOnlyOnceTheRefreshIntervalElapses() {
        FakeKms kms = new FakeKms([(VERSION_1): NOW - Duration.ofDays(1)])
        MutableClock clock = new MutableClock(NOW)
        KmsTokenSigner signer = new KmsTokenSigner(kms, clock)

        signer.refresh()
        clock.now = NOW + KmsTokenSigner.REFRESH_INTERVAL
        signer.refresh()
        assert kms.listCalls == 1

        clock.now = NOW + KmsTokenSigner.REFRESH_INTERVAL + Duration.ofSeconds(1)
        signer.refresh()
        assert kms.listCalls == 2
    }

    @Test
    void testRefreshPublishesANewlyEnabledVersionWithoutWaitingForTheMaximumStaleness() {
        FakeKms kms = new FakeKms([(VERSION_1): NOW - Duration.ofDays(90), (VERSION_2): NOW])
        kms.versions.remove(VERSION_2)
        MutableClock clock = new MutableClock(NOW)
        KmsTokenSigner signer = new KmsTokenSigner(kms, clock)
        signer.refresh()

        kms.versions[VERSION_2] = NOW
        clock.now = NOW + KmsTokenSigner.REFRESH_INTERVAL + Duration.ofSeconds(1)
        signer.refresh()

        assert signer.publishedKeys()*.version.toSet() == [VERSION_1, VERSION_2].toSet()
    }

    @Test
    void testAFailedRefreshKeepsServingTheLoadedKeys() {
        FakeKms kms = new FakeKms([(VERSION_1): NOW - Duration.ofDays(1)])
        MutableClock clock = new MutableClock(NOW)
        KmsTokenSigner signer = new KmsTokenSigner(kms, clock)
        signer.refresh()

        kms.listingFails = true
        clock.now = NOW + KmsTokenSigner.REFRESH_INTERVAL + Duration.ofSeconds(1)
        signer.refresh()

        assert kms.listCalls == 2
        assert signer.publishedKeys()*.version == [VERSION_1]
        assert verifiesWith(signer.sign([sub: "alice"]), kms.publicKeys[VERSION_1])
        assert kms.listCalls == 2
    }

    @Test
    void testRefreshOnAColdInstanceSwallowsAKmsFailureAndStartsTheBackoff() {
        FakeKms kms = new FakeKms([(VERSION_1): NOW - Duration.ofDays(1)])
        kms.listingFails = true
        KmsTokenSigner signer = new KmsTokenSigner(kms, fixedClock(NOW))

        signer.refresh()

        assertThrows(SigningException) { signer.publishedKeys() }
        assert kms.listCalls == 1
    }

    @Test
    void testAnAnswerWithNoEnabledVersionIsCachedLikeAnyOther() {
        FakeKms kms = new FakeKms([:])
        KmsTokenSigner signer = new KmsTokenSigner(kms, fixedClock(NOW))

        assert signer.publishedKeys().isEmpty()
        assert signer.publishedKeys().isEmpty()
        assert kms.listCalls == 1
    }

    @Test
    void testRefusesToReturnASignatureThatDoesNotVerify() {
        FakeKms kms = new FakeKms([(VERSION_1): NOW - Duration.ofDays(1)])
        kms.signWithWrongKey = true

        assertThrows(SigningException) { new KmsTokenSigner(kms, fixedClock(NOW)).sign([sub: "alice"]) }
    }

    @Test
    void testFailsWhenNoVersionIsEnabled() {
        assertThrows(SigningException) { new KmsTokenSigner(new FakeKms([:]), fixedClock(NOW)).sign([sub: "alice"]) }
    }

    @Test
    void testTokenFromOneVersionDoesNotVerifyWithAnother() {
        FakeKms kms = new FakeKms([(VERSION_1): NOW - Duration.ofDays(90), (VERSION_2): NOW - Duration.ofDays(1)])
        String token = new KmsTokenSigner(kms, fixedClock(NOW)).sign([sub: "alice"])

        assertThrows(SignatureException) { Jwts.parser().verifyWith(kms.publicKeys[VERSION_1]).build().parseSignedClaims(token) }
    }

    @Test
    void testAFailedLoadIsNotRetriedUntilTheBackoffElapses() {
        FakeKms kms = new FakeKms([(VERSION_1): NOW - Duration.ofDays(1)])
        kms.listingFails = true
        MutableClock clock = new MutableClock(NOW)
        KmsTokenSigner signer = new KmsTokenSigner(kms, clock)

        SigningException first = assertThrows(SigningException) { signer.publishedKeys() }
        assert first.cause instanceof IOException
        clock.now = NOW + KmsTokenSigner.FAILURE_BACKOFF
        SigningException suppressed = assertThrows(SigningException) { signer.publishedKeys() }
        assert suppressed.message.contains("SERVICE_DISABLED")
        assert kms.listCalls == 1

        clock.now = NOW + KmsTokenSigner.FAILURE_BACKOFF + Duration.ofSeconds(1)
        assertThrows(SigningException) { signer.publishedKeys() }
        assert kms.listCalls == 2
    }

    @Test
    void testRecoversOnceKmsAnswersAfterTheBackoff() {
        FakeKms kms = new FakeKms([(VERSION_1): NOW - Duration.ofDays(1)])
        kms.listingFails = true
        MutableClock clock = new MutableClock(NOW)
        KmsTokenSigner signer = new KmsTokenSigner(kms, clock)
        assertThrows(SigningException) { signer.publishedKeys() }

        kms.listingFails = false
        clock.now = NOW + KmsTokenSigner.FAILURE_BACKOFF + Duration.ofSeconds(1)

        assert signer.publishedKeys()*.version == [VERSION_1]
        assert verifiesWith(signer.sign([sub: "alice"]), kms.publicKeys[VERSION_1])
    }

    private static boolean verifiesWith(String token, RSAPublicKey key) {
        return Jwts.parser().verifyWith(key).build().parseSignedClaims(token).payload.subject == "alice"
    }

    private static Clock fixedClock(Instant instant) {
        return Clock.fixed(instant, ZoneOffset.UTC)
    }

    static class MutableClock extends Clock {
        Instant now

        MutableClock(Instant now) {
            this.now = now
        }

        @Override
        java.time.ZoneId getZone() {
            return ZoneOffset.UTC
        }

        @Override
        Clock withZone(java.time.ZoneId zone) {
            return this
        }

        @Override
        Instant instant() {
            return now
        }
    }

    static class FakeKms implements KmsClient {
        final Map<String, Instant> versions
        final Map<String, KeyPair> keyPairs = [:]
        final Map<String, RSAPublicKey> publicKeys = [:]
        final List<String> signedWith = []
        final AtomicInteger listCallCount = new AtomicInteger()
        Duration listingDelay = Duration.ZERO
        boolean signWithWrongKey = false
        boolean listingFails = false

        FakeKms(Map<String, Instant> versions) {
            this.versions = versions
            versions.keySet().each { String version ->
                KeyPair keyPair = generateKeyPair()
                keyPairs[version] = keyPair
                publicKeys[version] = keyPair.public as RSAPublicKey
            }
        }

        int getListCalls() {
            return listCallCount.get()
        }

        @Override
        Map<String, Instant> listEnabledVersions(String cryptoKeyName) {
            assert cryptoKeyName == KmsTokenSigner.ACCESS_TOKEN_KEY
            listCallCount.incrementAndGet()
            Thread.sleep(listingDelay.toMillis())
            if (listingFails) {
                throw new IOException("KMS call GET failed with 403: SERVICE_DISABLED")
            }
            return versions
        }

        @Override
        RSAPublicKey getPublicKey(String versionName) {
            return publicKeys[versionName]
        }

        @Override
        byte[] asymmetricSign(String versionName, byte[] sha256Digest) {
            signedWith << versionName
            KeyPair keyPair = signWithWrongKey ? generateKeyPair() : keyPairs[versionName]
            Signature signer = Signature.getInstance("NONEwithRSA")
            signer.initSign(keyPair.private)
            signer.update(sha256DigestInfo(sha256Digest))
            return signer.sign()
        }

        @Override
        byte[] macSign(String versionName, byte[] data) {
            throw new UnsupportedOperationException("Access token signing never computes a MAC")
        }

        @Override
        boolean macVerify(String versionName, byte[] data, byte[] mac) {
            throw new UnsupportedOperationException("Access token signing never verifies a MAC")
        }

        private static byte[] sha256DigestInfo(byte[] digest) {
            byte[] prefix = [0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20] as byte[]
            ByteArrayOutputStream digestInfo = new ByteArrayOutputStream()
            digestInfo.write(prefix)
            digestInfo.write(digest)
            return digestInfo.toByteArray()
        }

        private static KeyPair generateKeyPair() {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA")
            generator.initialize(2048)
            return generator.generateKeyPair()
        }
    }
}
