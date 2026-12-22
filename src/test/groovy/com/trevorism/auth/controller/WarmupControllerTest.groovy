package com.trevorism.auth.controller

import com.trevorism.auth.signing.RefreshTokenMac
import com.trevorism.auth.signing.TokenSigner
import io.micronaut.http.HttpStatus
import org.junit.jupiter.api.Test

class WarmupControllerTest {

    @Test
    void testWarmupLoadsTheSigningKeysBeforeTheInstanceTakesTraffic() {
        List<String> refreshed = []
        WarmupController controller = new WarmupController()
        controller.tokenSigner = [refresh: { refreshed << "access" }] as TokenSigner
        controller.refreshTokenMac = [refresh: { refreshed << "refresh" }] as RefreshTokenMac

        assert controller.warmup().status() == HttpStatus.OK
        assert refreshed == ["access", "refresh"]
    }
}
