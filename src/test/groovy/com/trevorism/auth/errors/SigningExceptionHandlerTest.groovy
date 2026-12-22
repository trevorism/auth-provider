package com.trevorism.auth.errors

import com.trevorism.auth.signing.SigningException
import io.micronaut.http.HttpResponse
import io.micronaut.http.HttpStatus
import org.junit.jupiter.api.Test

class SigningExceptionHandlerTest {

    @Test
    void testSigningFailuresAreServiceUnavailable() {
        HttpResponse response = new SigningExceptionHandler().handle(null, new SigningException("KMS call failed with 503"))

        assert response.status == HttpStatus.SERVICE_UNAVAILABLE
        assert response.body() == "Token signing is unavailable"
    }
}
