package com.trevorism.auth.signing

import org.junit.jupiter.api.Test

class SigningKeyRefresherTest {

    @Test
    void testRefreshesTheTokenSigner() {
        int refreshes = 0
        SigningKeyRefresher refresher = new SigningKeyRefresher(tokenSigner: [refresh: { refreshes++ }] as TokenSigner)

        refresher.refresh()

        assert refreshes == 1
    }
}
