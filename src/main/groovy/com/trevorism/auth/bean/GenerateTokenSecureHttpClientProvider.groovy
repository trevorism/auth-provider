package com.trevorism.auth.bean

import com.trevorism.http.HttpClient
import com.trevorism.https.SecureHttpClient
import com.trevorism.https.SecureHttpClientBase
import com.trevorism.https.token.ObtainTokenStrategy
import jakarta.inject.Inject
import jakarta.inject.Named

@jakarta.inject.Singleton
class GenerateTokenSecureHttpClientProvider implements TenantTokenSecureHttpClientProvider {
    @Inject
    @Named("injectableHttpClient")
    private HttpClient singletonClient

    @Inject
    private AuthServiceTokenSource authServiceTokenSource

    @Override
    SecureHttpClient getSecureHttpClient(String tenantId) {
        return new GenerateTokenSecureHttpClient(singletonClient, new GenerateTokenStrategy(authServiceTokenSource, tenantId))
    }
}

class GenerateTokenSecureHttpClient extends SecureHttpClientBase {
    GenerateTokenSecureHttpClient(HttpClient singletonClient, ObtainTokenStrategy strategy) {
        super(singletonClient, strategy)
    }
}

class GenerateTokenStrategy implements ObtainTokenStrategy {

    private final AuthServiceTokenSource authServiceTokenSource
    private final String tenantId

    GenerateTokenStrategy(AuthServiceTokenSource authServiceTokenSource, String tenantId) {
        this.authServiceTokenSource = authServiceTokenSource
        this.tenantId = tenantId
    }

    @Override
    String getToken() {
        return authServiceTokenSource.authServiceToken(tenantId)
    }

    @Override
    void setHttpClient(HttpClient httpClient) {
        //Do nothing
    }
}
