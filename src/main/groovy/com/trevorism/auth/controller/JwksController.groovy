package com.trevorism.auth.controller

import com.trevorism.auth.signing.Jwks
import com.trevorism.auth.signing.TokenSigner
import io.micronaut.http.HttpResponse
import io.micronaut.http.HttpStatus
import io.micronaut.http.MediaType
import io.micronaut.http.annotation.Controller
import io.micronaut.http.annotation.Get
import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag
import jakarta.inject.Inject
import org.slf4j.Logger
import org.slf4j.LoggerFactory

@Controller("/.well-known")
class JwksController {

    private static final Logger log = LoggerFactory.getLogger(JwksController)
    static final String CACHE_CONTROL = "public, max-age=600"

    @Inject
    private TokenSigner tokenSigner

    @Tag(name = "Key Operations")
    @Operation(summary = "Public keys that verify RS256 tokens issued by this service, as a JSON Web Key Set")
    @Get(value = "/jwks.json", produces = MediaType.APPLICATION_JSON)
    HttpResponse<Map> jwks() {
        try {
            Map body = [keys: tokenSigner.publishedKeys().collect { Jwks.toJwk(it) }]
            return HttpResponse.ok(body).header("Cache-Control", CACHE_CONTROL)
        } catch (Exception e) {
            log.error("Unable to publish signing keys: ${e.message}")
            return HttpResponse.<Map> status(HttpStatus.SERVICE_UNAVAILABLE).header("Cache-Control", "no-store")
        }
    }
}
