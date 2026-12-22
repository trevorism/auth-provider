package com.trevorism.auth.errors

import com.trevorism.auth.signing.SigningException
import io.micronaut.http.HttpRequest
import io.micronaut.http.HttpResponse
import io.micronaut.http.HttpStatus
import io.micronaut.http.annotation.Produces
import io.micronaut.http.server.exceptions.ExceptionHandler
import org.slf4j.Logger
import org.slf4j.LoggerFactory

@Produces
@jakarta.inject.Singleton
class SigningExceptionHandler implements ExceptionHandler<SigningException, HttpResponse> {

    private static final Logger log = LoggerFactory.getLogger(SigningExceptionHandler)

    @Override
    HttpResponse handle(HttpRequest request, SigningException exception) {
        log.error("Token signing is unavailable: ${exception.message}")
        return HttpResponse.status(HttpStatus.SERVICE_UNAVAILABLE).body("Token signing is unavailable")
    }
}
