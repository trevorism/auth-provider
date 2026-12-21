package com.trevorism.auth.controller

import com.trevorism.auth.signing.LocalTokenSigner
import com.trevorism.auth.signing.SigningException
import com.trevorism.auth.signing.TokenSigner
import io.micronaut.http.HttpResponse
import io.micronaut.http.HttpStatus
import org.junit.jupiter.api.Test

class JwksControllerTest {

    @Test
    void testPublishesEveryKeyAsACacheableJwkSet() {
        LocalTokenSigner signer = new LocalTokenSigner()
        JwksController controller = new JwksController()
        controller.tokenSigner = signer

        HttpResponse<Map> response = controller.jwks()

        assert response.status() == HttpStatus.OK
        assert response.header("Cache-Control") == JwksController.CACHE_CONTROL
        List<Map> keys = response.body().keys
        assert keys.size() == 1
        assert keys.first().kid == signer.publishedKeys().first().kid
        assert keys.first().alg == "RS256"
        assert !keys.first().containsKey("d")
    }

    @Test
    void testAnswersServiceUnavailableWhenKeysCannotBeLoaded() {
        JwksController controller = new JwksController()
        controller.tokenSigner = [publishedKeys: { throw new SigningException("KMS call failed with 403") }] as TokenSigner

        HttpResponse<Map> response = controller.jwks()

        assert response.status() == HttpStatus.SERVICE_UNAVAILABLE
        assert response.header("Cache-Control") == "no-store"
    }
}
