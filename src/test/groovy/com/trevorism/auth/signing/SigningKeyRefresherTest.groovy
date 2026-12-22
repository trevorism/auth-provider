package com.trevorism.auth.signing

import org.junit.jupiter.api.Test

class SigningKeyRefresherTest {

    @Test
    void testRefreshesTheAccessAndRefreshTokenKeys() {
        List<String> refreshed = []
        SigningKeyRefresher refresher = new SigningKeyRefresher(tokenSigner: [refresh: { refreshed << "access" }] as TokenSigner,
                refreshTokenMac: [refresh: { refreshed << "refresh" }] as RefreshTokenMac)

        refresher.refresh()

        assert refreshed == ["access", "refresh"]
    }
}
