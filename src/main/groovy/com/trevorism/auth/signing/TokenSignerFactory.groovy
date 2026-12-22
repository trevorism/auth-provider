package com.trevorism.auth.signing

import io.micronaut.context.annotation.Factory
import jakarta.inject.Singleton
import org.slf4j.Logger
import org.slf4j.LoggerFactory

import java.time.Clock

@Factory
class TokenSignerFactory {

    private static final Logger log = LoggerFactory.getLogger(TokenSignerFactory)

    @Singleton
    KmsClient kmsClient() {
        return new RestKmsClient()
    }

    @Singleton
    TokenSigner tokenSigner(KmsClient kmsClient) {
        return create(System.getenv(), kmsClient)
    }

    @Singleton
    RefreshTokenMac refreshTokenMac(KmsClient kmsClient) {
        return createRefreshTokenMac(System.getenv(), kmsClient)
    }

    static TokenSigner create(Map<String, String> environment, KmsClient kmsClient) {
        if (usesKms(environment)) {
            log.info("Signing RS256 tokens with Cloud KMS key ${KmsTokenSigner.ACCESS_TOKEN_KEY}")
            return new KmsTokenSigner(kmsClient, Clock.systemUTC())
        }
        log.info("Signing RS256 tokens with an ephemeral local key that production never trusts")
        return new LocalTokenSigner()
    }

    static RefreshTokenMac createRefreshTokenMac(Map<String, String> environment, KmsClient kmsClient) {
        if (usesKms(environment)) {
            log.info("Signing refresh tokens with Cloud KMS key ${KmsRefreshTokenMac.REFRESH_TOKEN_KEY}")
            return new KmsRefreshTokenMac(kmsClient, Clock.systemUTC())
        }
        log.info("Signing refresh tokens with an ephemeral local key")
        return new LocalRefreshTokenMac()
    }

    static boolean usesKms(Map<String, String> environment) {
        return environment.GAE_ENV && !isPullRequestVersion(environment.GAE_VERSION)
    }

    private static boolean isPullRequestVersion(String version) {
        return version ==~ /pr-\d+/
    }
}
