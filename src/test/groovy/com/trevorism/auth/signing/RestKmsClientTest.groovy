package com.trevorism.auth.signing

import org.junit.jupiter.api.Test

import java.net.http.HttpTimeoutException
import java.nio.charset.StandardCharsets
import java.util.zip.CRC32C

import static org.junit.jupiter.api.Assertions.assertThrows

class RestKmsClientTest {

    static final String KEY = "projects/p/locations/l/keyRings/r/cryptoKeys/k"
    static final String VERSION = "${KEY}/cryptoKeyVersions/1"
    static final byte[] DATA = "header.payload".getBytes(StandardCharsets.US_ASCII)
    static final byte[] MAC = (1..32).collect { it as byte } as byte[]

    @Test
    void testUnreachableKmsIsASigningFailure() {
        SigningException exception = assertThrows(SigningException, () -> RestKmsClient.calling("cloudkms.googleapis.com") { throw new HttpTimeoutException("request timed out") })

        assert exception.message == "Unable to reach cloudkms.googleapis.com: request timed out"
        assert exception.cause instanceof HttpTimeoutException
    }

    @Test
    void testInterruptedKmsCallIsASigningFailureThatKeepsTheInterrupt() {
        SigningException exception = assertThrows(SigningException, () -> RestKmsClient.calling("cloudkms.googleapis.com") { throw new InterruptedException() })

        assert exception.message == "Interrupted while calling cloudkms.googleapis.com"
        assert Thread.interrupted()
    }

    @Test
    void testSuccessfulKmsCallReturnsItsAnswer() {
        assert RestKmsClient.calling("cloudkms.googleapis.com") { "answer" } == "answer"
    }

    @Test
    void testFirstPageRequestsOnlyEnabledVersions() {
        assert RestKmsClient.enabledVersionsPath(KEY, "") == "${KEY}/cryptoKeyVersions?filter=state%3DENABLED&pageSize=100&pageToken="
    }

    @Test
    void testPageTokensAreUrlEncoded() {
        String path = RestKmsClient.enabledVersionsPath(KEY, "Ab+c/d=&e")

        assert path.endsWith("pageToken=Ab%2Bc%2Fd%3D%26e")
        assert URI.create("https://cloudkms.googleapis.com/v1/" + path).query.endsWith("pageToken=Ab+c/d=&e")
    }

    @Test
    void testMacSignRequestCarriesTheDataAndItsChecksum() {
        assert RestKmsClient.macSignRequest(DATA) == [data: encode(DATA), dataCrc32c: crc32c(DATA)]
    }

    @Test
    void testMacIsReturnedWhenBothChecksumsHold() {
        Map response = [verifiedDataCrc32c: true, mac: encode(MAC), macCrc32c: crc32c(MAC)]

        assert RestKmsClient.macFrom(response, VERSION) == MAC
    }

    @Test
    void testMacIsRefusedWhenKmsDidNotVerifyTheDataChecksum() {
        Map response = [mac: encode(MAC), macCrc32c: crc32c(MAC)]

        assertThrows(SigningException, () -> RestKmsClient.macFrom(response, VERSION))
    }

    @Test
    void testMacIsRefusedWhenItDoesNotMatchItsChecksum() {
        Map response = [verifiedDataCrc32c: true, mac: encode(MAC), macCrc32c: crc32c(DATA)]

        assertThrows(SigningException, () -> RestKmsClient.macFrom(response, VERSION))
    }

    @Test
    void testMacVerifyRequestCarriesDataMacAndBothChecksums() {
        assert RestKmsClient.macVerifyRequest(DATA, MAC) == [data: encode(DATA), dataCrc32c: crc32c(DATA), mac: encode(MAC), macCrc32c: crc32c(MAC)]
    }

    @Test
    void testMacVerificationSucceedsWhenSuccessAndItsIntegrityFieldAgree() {
        Map response = [verifiedDataCrc32c: true, verifiedMacCrc32c: true, success: true, verifiedSuccessIntegrity: true]

        assert RestKmsClient.macVerified(response, VERSION)
    }

    @Test
    void testMacVerificationFailsWhenKmsOmitsBothFalseFields() {
        Map response = [verifiedDataCrc32c: true, verifiedMacCrc32c: true]

        assert !RestKmsClient.macVerified(response, VERSION)
    }

    @Test
    void testMacVerificationIsRefusedWhenSuccessContradictsItsIntegrityField() {
        assertThrows(SigningException, () -> RestKmsClient.macVerified([verifiedDataCrc32c: true, verifiedMacCrc32c: true, success: true], VERSION))
        assertThrows(SigningException, () -> RestKmsClient.macVerified([verifiedDataCrc32c: true, verifiedMacCrc32c: true, verifiedSuccessIntegrity: true], VERSION))
    }

    @Test
    void testMacVerificationIsRefusedWhenKmsDidNotVerifyTheChecksums() {
        assertThrows(SigningException, () -> RestKmsClient.macVerified([verifiedMacCrc32c: true, success: true, verifiedSuccessIntegrity: true], VERSION))
        assertThrows(SigningException, () -> RestKmsClient.macVerified([verifiedDataCrc32c: true, success: true, verifiedSuccessIntegrity: true], VERSION))
    }

    private static String encode(byte[] bytes) {
        return Base64.encoder.encodeToString(bytes)
    }

    private static String crc32c(byte[] bytes) {
        CRC32C checksum = new CRC32C()
        checksum.update(bytes)
        return String.valueOf(checksum.value)
    }
}
