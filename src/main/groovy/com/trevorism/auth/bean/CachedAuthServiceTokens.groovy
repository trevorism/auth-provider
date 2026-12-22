package com.trevorism.auth.bean

import java.time.Clock

class CachedAuthServiceTokens implements AuthServiceTokenSource {

    private final AuthServiceTokenSource source
    private final ExpiringTokenCache cache

    CachedAuthServiceTokens(AuthServiceTokenSource source, Clock clock) {
        this.source = source
        this.cache = new ExpiringTokenCache(clock)
    }

    @Override
    String authServiceToken(String tenantId, String audience) {
        return cache.get([tenantId, audience]) { source.authServiceToken(tenantId, audience) }
    }
}
