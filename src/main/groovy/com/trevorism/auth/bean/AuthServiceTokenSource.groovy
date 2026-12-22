package com.trevorism.auth.bean

interface AuthServiceTokenSource {

    String authServiceToken(String tenantId, String audience)
}
