package com.trevorism.auth.service

import com.trevorism.auth.model.App
import com.trevorism.auth.model.Identity
import com.trevorism.auth.model.TokenRequest
import com.trevorism.auth.model.User
import com.trevorism.auth.signing.TokenSigner
import com.trevorism.secure.Roles
import jakarta.inject.Inject

import java.time.Clock
import java.time.Duration

@jakarta.inject.Singleton
class AccessTokenMinter {

    public static final String ISSUER = "https://trevorism.com"
    public static final String DEFAULT_AUDIENCE = "trevorism.com"
    public static final String AUTH_SERVICE_ENTITY_TYPE = "auth"
    public static final Duration ACCESS_TOKEN_LIFETIME = Duration.ofMinutes(15)
    public static final Duration INTERNAL_TOKEN_LIFETIME = Duration.ofHours(2)

    @Inject
    private TokenSigner tokenSigner

    private Clock clock = Clock.systemUTC()

    String accessToken(Identity identity, String audience) {
        return mint(identity.getIdentifer(), audience, ACCESS_TOKEN_LIFETIME, identityClaims(identity))
    }

    String authServiceToken(App authService, String audience) {
        Map<String, Object> claims = identityClaims(authService)
        claims.put("entityType", AUTH_SERVICE_ENTITY_TYPE)
        return mint(authService.getIdentifer(), audience, ACCESS_TOKEN_LIFETIME, claims)
    }

    String internalToken(Identity identity, String audience, String tenantId) {
        Map<String, Object> claims = [role: Roles.INTERNAL, dbId: identity.id, entityType: typeOf(identity)]
        if (tenantId) {
            claims.put("tenant", tenantId)
        }
        if (identity.permissions != null) {
            claims.put("permissions", identity.permissions)
        }
        return mint(identity.getIdentifer(), audience, INTERNAL_TOKEN_LIFETIME, claims)
    }

    String canaryToken(String subject) {
        return mint(subject, null, ACCESS_TOKEN_LIFETIME, [role: Roles.SYSTEM, entityType: TokenRequest.APP_TYPE])
    }

    static String typeOf(Identity identity) {
        return identity instanceof User ? TokenRequest.USER_TYPE : TokenRequest.APP_TYPE
    }

    private String mint(String subject, String audience, Duration lifetime, Map<String, Object> identityClaims) {
        long issuedAt = clock.instant().epochSecond
        Map<String, Object> claims = [
                sub: subject,
                iss: ISSUER,
                aud: [audience ?: DEFAULT_AUDIENCE],
                iat: issuedAt,
                exp: issuedAt + lifetime.seconds,
                jti: UUID.randomUUID().toString()
        ]
        claims.putAll(identityClaims)
        return tokenSigner.sign(claims)
    }

    private static Map<String, Object> identityClaims(Identity identity) {
        Map<String, Object> claims = [role: roleOf(identity), dbId: identity.id, entityType: typeOf(identity)]
        if (identity.tenantGuid) {
            claims.put("tenant", identity.tenantGuid)
        }
        if (identity.permissions) {
            claims.put("permissions", identity.permissions)
        }
        return claims
    }

    private static String roleOf(Identity identity) {
        if (!(identity instanceof User)) {
            return Roles.SYSTEM
        }
        if (!identity.admin) {
            return Roles.USER
        }
        return identity.tenantGuid ? Roles.TENANT_ADMIN : Roles.ADMIN
    }
}
