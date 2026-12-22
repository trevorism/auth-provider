package com.trevorism.auth.bean

import com.trevorism.ClasspathBasedPropertiesProvider
import com.trevorism.PropertiesProvider
import com.trevorism.auth.service.AccessTokenMinter
import com.trevorism.auth.signing.TokenSignerFactory
import com.trevorism.http.HttpClient
import io.micronaut.context.annotation.Factory
import jakarta.inject.Named
import jakarta.inject.Singleton
import org.slf4j.Logger
import org.slf4j.LoggerFactory

import java.time.Clock

@Factory
class AuthServiceTokenSourceFactory {

    private static final Logger log = LoggerFactory.getLogger(AuthServiceTokenSourceFactory)

    @Singleton
    AuthServiceTokenSource authServiceTokenSource(AccessTokenMinter accessTokenMinter, @Named("injectableHttpClient") HttpClient httpClient) {
        return create(System.getenv(), new ClasspathBasedPropertiesProvider(), accessTokenMinter, httpClient)
    }

    static AuthServiceTokenSource create(Map<String, String> environment, PropertiesProvider properties, AccessTokenMinter accessTokenMinter, HttpClient httpClient) {
        Clock clock = Clock.systemUTC()
        String clientId = properties.getProperty("clientId")
        if (TokenSignerFactory.usesKms(environment)) {
            log.info("Signing auth service tokens for outgoing calls")
            return new CachedAuthServiceTokens(new SelfSignedAuthServiceTokens(accessTokenMinter, clientId), clock)
        }
        log.info("Exchanging app credentials with production auth for outgoing auth service tokens")
        return new CachedAuthServiceTokens(new ExchangedAuthServiceTokens(httpClient, clientId, properties.getProperty("clientSecret"), clock), clock)
    }
}
