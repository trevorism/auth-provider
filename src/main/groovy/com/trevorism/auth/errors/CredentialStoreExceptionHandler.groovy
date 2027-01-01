package com.trevorism.auth.errors

import io.micronaut.http.HttpRequest
import io.micronaut.http.HttpResponse
import io.micronaut.http.HttpStatus
import io.micronaut.http.annotation.Produces
import io.micronaut.http.server.exceptions.ExceptionHandler
import org.slf4j.Logger
import org.slf4j.LoggerFactory

@Produces
@jakarta.inject.Singleton
class CredentialStoreExceptionHandler implements ExceptionHandler<CredentialStoreException, HttpResponse> {

    private static final Logger log = LoggerFactory.getLogger(CredentialStoreExceptionHandler)

    @Override
    HttpResponse handle(HttpRequest request, CredentialStoreException exception) {
        log.error("The credential store is unavailable: ${exception.message}", exception)
        return HttpResponse.status(HttpStatus.SERVICE_UNAVAILABLE).body("The credential store is unavailable")
    }
}
