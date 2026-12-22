package com.trevorism.auth.signing

import com.trevorism.HttpJwksSource
import com.trevorism.JwksKeyCache
import com.trevorism.PropertiesProvider
import com.trevorism.TokenVerifier
import com.trevorism.micronaut.TokenVerifierFactory
import io.micronaut.context.annotation.Factory
import io.micronaut.context.annotation.Replaces
import jakarta.inject.Singleton
import org.slf4j.Logger
import org.slf4j.LoggerFactory

import java.time.Clock

@Factory
class TrustedKeysFactory {

    private static final Logger log = LoggerFactory.getLogger(TrustedKeysFactory)

    @Singleton
    @Replaces(bean = TokenVerifier, factory = TokenVerifierFactory)
    TokenVerifier tokenVerifier(TokenSigner tokenSigner, PropertiesProvider propertiesProvider) {
        return create(System.getenv(), tokenSigner, propertiesProvider)
    }

    static TokenVerifier create(Map<String, String> environment, TokenSigner tokenSigner, PropertiesProvider propertiesProvider) {
        Clock clock = Clock.systemUTC()
        TrustedKeysSource source
        if (TokenSignerFactory.usesKms(environment)) {
            log.info("Trusting tokens signed by this service's published keys")
            source = new TrustedKeysSource(tokenSigner, null)
        } else {
            log.info("Trusting tokens signed by this service's local key or by production keys")
            source = new TrustedKeysSource(tokenSigner, new HttpJwksSource(URI.create(TokenVerifier.DEFAULT_JWKS_URL)))
        }
        return new TokenVerifier(new JwksKeyCache(source, clock), legacySigningKey(propertiesProvider), clock)
    }

    private static String legacySigningKey(PropertiesProvider propertiesProvider) {
        try {
            return propertiesProvider.getProperty(TokenVerifier.SIGNING_KEY_PROPERTY)
        } catch (RuntimeException ignored) {
            return null
        }
    }
}
