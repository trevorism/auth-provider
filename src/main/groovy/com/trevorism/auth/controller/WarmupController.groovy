package com.trevorism.auth.controller

import com.trevorism.auth.service.HashUtils
import com.trevorism.auth.signing.RefreshTokenMac
import com.trevorism.auth.signing.TokenSigner
import io.micronaut.http.HttpResponse
import io.micronaut.http.annotation.Controller
import io.micronaut.http.annotation.Get
import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.responses.ApiResponse
import io.swagger.v3.oas.annotations.tags.Tag
import jakarta.inject.Inject

@Controller("/_ah")
class WarmupController {

    @Inject
    private TokenSigner tokenSigner
    @Inject
    private RefreshTokenMac refreshTokenMac

    @Tag(name = "Warmup Operations")
    @Operation(summary = "Warmup")
    @ApiResponse(responseCode = "200")
    @Get(value = "/warmup")
    HttpResponse warmup() {
        tokenSigner.refresh()
        refreshTokenMac.refresh()
        compilePasswordHashing()
        return HttpResponse.ok()
    }

    private static void compilePasswordHashing() {
        2.times { HashUtils.createPasswordAndSalt("warmup") }
    }
}
