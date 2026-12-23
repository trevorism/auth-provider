package com.trevorism.auth.signing

import com.trevorism.HttpJwksSource
import com.trevorism.JwksKeyCache
import com.trevorism.TokenVerifier
import com.trevorism.micronaut.TokenVerifierFactory
import io.micronaut.context.annotation.Context
import io.micronaut.context.annotation.Factory
import io.micronaut.context.annotation.Replaces
import org.slf4j.Logger
import org.slf4j.LoggerFactory

import java.time.Clock

@Factory
class TrustedKeysFactory {

    private static final Logger log = LoggerFactory.getLogger(TrustedKeysFactory)

    @Context
    @Replaces(bean = TokenVerifier, factory = TokenVerifierFactory)
    TokenVerifier tokenVerifier(TokenSigner tokenSigner) {
        return create(System.getenv(), tokenSigner)
    }

    static TokenVerifier create(Map<String, String> environment, TokenSigner tokenSigner) {
        Clock clock = Clock.systemUTC()
        TrustedKeysSource source
        if (TokenSignerFactory.usesKms(environment)) {
            log.info("Trusting tokens signed by this service's published keys")
            source = new TrustedKeysSource(tokenSigner, null)
        } else {
            log.info("Trusting tokens signed by this service's local key or by production keys")
            source = new TrustedKeysSource(tokenSigner, new HttpJwksSource(URI.create(TokenVerifier.DEFAULT_JWKS_URL)))
        }
        JwksKeyCache keyCache = new JwksKeyCache(source, clock)
        keyCache.preload()
        return new TokenVerifier(keyCache, clock)
    }
}
