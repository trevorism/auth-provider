package com.trevorism.auth.bean

import com.google.gson.Gson
import com.trevorism.http.HttpClient

import java.time.Clock

class ExchangedAuthServiceTokens implements AuthServiceTokenSource {

    static final String TOKEN_URL = "https://auth.trevorism.com/token"
    static final String EXCHANGE_URL = "https://auth.trevorism.com/token/auth-service"

    private static final Gson gson = new Gson()

    private final HttpClient httpClient
    private final String clientId
    private final String clientSecret
    private final ExpiringTokenCache appTokens

    ExchangedAuthServiceTokens(HttpClient httpClient, String clientId, String clientSecret, Clock clock) {
        this.httpClient = httpClient
        this.clientId = clientId
        this.clientSecret = clientSecret
        this.appTokens = new ExpiringTokenCache(clock)
    }

    @Override
    String authServiceToken(String tenantId, String audience) {
        Map<String, String> headers = [Authorization: "Bearer ${appToken()}".toString()]
        return httpClient.post(EXCHANGE_URL, gson.toJson([tenantId: tenantId, audience: audience]), headers).value
    }

    private String appToken() {
        return appTokens.get(clientId) { httpClient.post(TOKEN_URL, gson.toJson([id: clientId, password: clientSecret, type: "app"])) }
    }
}
