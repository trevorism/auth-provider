package com.trevorism.auth.controller

import com.trevorism.auth.signing.TokenSigner
import io.micronaut.http.HttpStatus
import org.junit.jupiter.api.Test

class WarmupControllerTest {

    @Test
    void testWarmupLoadsTheSigningKeysBeforeTheInstanceTakesTraffic() {
        int refreshes = 0
        WarmupController controller = new WarmupController()
        controller.tokenSigner = [refresh: { refreshes++ }] as TokenSigner

        assert controller.warmup().status() == HttpStatus.OK
        assert refreshes == 1
    }
}
