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
    TokenSigner tokenSigner() {
        return create(System.getenv())
    }

    static TokenSigner create(Map<String, String> environment) {
        if (usesKms(environment)) {
            log.info("Signing RS256 tokens with Cloud KMS key ${KmsTokenSigner.ACCESS_TOKEN_KEY}")
            return new KmsTokenSigner(new RestKmsClient(), Clock.systemUTC())
        }
        log.info("Signing RS256 tokens with an ephemeral local key that production never trusts")
        return new LocalTokenSigner()
    }

    static boolean usesKms(Map<String, String> environment) {
        return environment.GAE_ENV && !isPullRequestVersion(environment.GAE_VERSION)
    }

    private static boolean isPullRequestVersion(String version) {
        return version ==~ /pr-\d+/
    }
}
