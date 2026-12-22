package com.trevorism.auth.bean

import com.trevorism.auth.model.App
import com.trevorism.auth.service.AccessTokenMinter

class SelfSignedAuthServiceTokens implements AuthServiceTokenSource {

    static final String AUTH_APP_ID = "5734899076038656"

    private final AccessTokenMinter accessTokenMinter
    private final String clientId

    SelfSignedAuthServiceTokens(AccessTokenMinter accessTokenMinter, String clientId) {
        this.accessTokenMinter = accessTokenMinter
        this.clientId = clientId
    }

    @Override
    String authServiceToken(String tenantId, String audience) {
        App authService = new App(id: AUTH_APP_ID, clientId: clientId, active: true, tenantGuid: tenantId)
        return accessTokenMinter.authServiceToken(authService, audience)
    }
}
