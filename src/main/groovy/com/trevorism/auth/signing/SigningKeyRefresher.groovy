package com.trevorism.auth.signing

import io.micronaut.scheduling.annotation.Scheduled
import jakarta.inject.Inject
import jakarta.inject.Singleton

@Singleton
class SigningKeyRefresher {

    @Inject
    TokenSigner tokenSigner
    @Inject
    RefreshTokenMac refreshTokenMac

    @Scheduled(fixedDelay = "1m", initialDelay = "0s")
    void refresh() {
        tokenSigner.refresh()
        refreshTokenMac.refresh()
    }
}
