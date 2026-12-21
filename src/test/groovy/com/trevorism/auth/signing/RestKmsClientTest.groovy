package com.trevorism.auth.signing

import org.junit.jupiter.api.Test

class RestKmsClientTest {

    static final String KEY = "projects/p/locations/l/keyRings/r/cryptoKeys/k"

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
}
