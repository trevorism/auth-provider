package com.trevorism.auth.errors

import io.micronaut.http.HttpResponse
import io.micronaut.http.HttpStatus
import org.junit.jupiter.api.Test

class CredentialStoreExceptionHandlerTest {

    @Test
    void testCredentialStoreFailuresAreServiceUnavailable() {
        HttpResponse response = new CredentialStoreExceptionHandler()
                .handle(null, new CredentialStoreException("Unable to read user credentials"))

        assert response.status == HttpStatus.SERVICE_UNAVAILABLE
        assert response.body() == "The credential store is unavailable"
    }

    @Test
    void testTheUnderlyingFailureIsKeptAsTheCause() {
        def cause = new IllegalStateException("datastore down")

        def exception = new CredentialStoreException("Unable to read user credentials", cause)

        assert exception.cause.is(cause)
    }
}
