package com.trevorism.auth.service

import com.trevorism.ClasspathBasedPropertiesProvider
import com.trevorism.PropertiesProvider
import com.trevorism.auth.errors.AuthException
import com.trevorism.auth.model.App
import com.trevorism.auth.model.Identity
import com.trevorism.auth.model.SupportedOauth2Provider
import com.trevorism.auth.model.TokenRequest
import com.trevorism.auth.model.User
import com.trevorism.auth.signing.TokenSigner
import com.trevorism.secure.Roles
import io.jsonwebtoken.Claims
import io.jsonwebtoken.Jws
import io.jsonwebtoken.Jwts
import io.jsonwebtoken.io.Decoders
import io.jsonwebtoken.security.Keys
import io.micronaut.security.authentication.Authentication
import jakarta.inject.Inject
import org.slf4j.Logger
import org.slf4j.LoggerFactory

import java.security.Key
import java.time.Duration
import java.time.Instant

@jakarta.inject.Singleton
class AccessTokenService implements TokenService {

    private static final Logger log = LoggerFactory.getLogger(AccessTokenService)

    public static final int FIFTEEN_MINUTES_IN_SECONDS = 60 * 15
    public static final int ONE_DAY_IN_SECONDS = 60 * 60 * 24
    public static final int TWO_HOURS_IN_SECONDS = 60 * 60 * 2
    public static final String REFRESH_AUDIENCE = "refresh_auth.trevorism.com"
    public static final String AUTH_SERVICE_ENTITY_TYPE = "auth"
    private static final Duration LONGEST_REFRESH_LIFETIME = Duration.ofSeconds(ONE_DAY_IN_SECONDS).plusMinutes(1)

    @Inject
    private TenantUserService tenantUserService
    @Inject
    private AppRegistrationService appRegistrationService
    @Inject
    private TokenSigner tokenSigner

    private PropertiesProvider propertiesProvider = new ClasspathBasedPropertiesProvider()

    @Override
    String issueCanaryToken(String subject) {
        long issuedAt = Instant.now().epochSecond
        Map<String, Object> claims = [
                sub       : subject,
                iss       : "https://trevorism.com",
                aud       : ["trevorism.com"],
                iat       : issuedAt,
                exp       : issuedAt + FIFTEEN_MINUTES_IN_SECONDS,
                jti       : UUID.randomUUID().toString(),
                role      : Roles.SYSTEM,
                entityType: TokenRequest.APP_TYPE
        ]
        return tokenSigner.sign(claims)
    }

    @Override
    Identity getValidatedIdentity(TokenRequest tokenRequest) {
        Identity identity = null
        if (tokenRequest.type == TokenRequest.USER_TYPE) {
            if(tenantUserService.validateCredentials(tokenRequest)) {
                identity = tenantUserService.getIdentity(tokenRequest)
            }
        }
        else{
            if(appRegistrationService.validateCredentials(tokenRequest)) {
                identity = appRegistrationService.getIdentity(tokenRequest.getId())
            }
        }
        if (identity && !belongsToTenant(identity, tokenRequest.tenantGuid)) {
            log.warn("Refused a token for ${identity.id}: its record claims a tenant other than the one it was read from")
            return null
        }
        return identity
    }

    @Override
    String issueToken(Identity identity, String audience) {
        return signAccessToken(identity, createClaimsMap(identity), audience)
    }

    String issueAuthServiceToken(App authService, String audience) {
        Map<String, String> claims = createClaimsMap(authService)
        claims.put("entityType", AUTH_SERVICE_ENTITY_TYPE)
        return signAccessToken(authService, claims, audience)
    }

    @Override
    String exchangeForAuthServiceToken(Authentication caller, String tenantId, String audience) {
        if (!isOwnApp(caller)) {
            log.warn("Refused an auth service token to ${caller?.name}: only auth's own app may exchange for one")
            throw new AuthException("Unable to issue an auth service token")
        }
        log.info("Issuing an auth service token for tenant ${tenantId ?: 'none'} to ${caller.name}")
        App authService = new App(id: caller.attributes.get("id"), clientId: caller.name, active: true, tenantGuid: tenantId)
        return issueAuthServiceToken(authService, audience)
    }

    boolean isOwnApp(Authentication caller) {
        String ownClientId = propertiesProvider.getProperty("clientId")
        Map<String, Object> attributes = caller?.attributes ?: [:]
        return ownClientId && caller?.name == ownClientId && attributes.get("type") == TokenRequest.APP_TYPE && !attributes.get("tenant")
    }

    private String signAccessToken(Identity identity, Map<String, String> claims, String audience) {
        Key key = Keys.hmacShaKeyFor(Decoders.BASE64.decode(propertiesProvider.getProperty("signingKey")))
        String audienceClaim = audience ?: "trevorism.com"
        return Jwts.builder()
                .subject(identity.getIdentifer())
                .issuer("https://trevorism.com")
                .issuedAt(new Date())
                .expiration(Date.from(Instant.now().plusSeconds(FIFTEEN_MINUTES_IN_SECONDS)))
                .audience().add(audienceClaim).and()
                .claims(claims)
                .signWith(key)
                .compressWith(Jwts.ZIP.GZIP)
                .compact()

    }

    private static LinkedHashMap<String, String> createClaimsMap(Identity identity) {
        Map claims = ["role": getRoleForIdentity(identity), "dbId": identity.id, "entityType": getTypeForIdentity(identity)]
        if (identity.tenantGuid) {
            claims.put("tenant", identity.tenantGuid)
        }
        if (identity.permissions) {
            claims.put("permissions", identity.permissions)
        }
        return claims
    }

    private static String getRoleForIdentity(Identity identity) {
        String role = Roles.SYSTEM
        if (identity instanceof User) {
            role = Roles.USER
            if (identity.admin) {
                if(identity.getTenantGuid()){
                    role = Roles.TENANT_ADMIN
                }
                else{
                    role = Roles.ADMIN
                }
            }
        }
        return role
    }

    @Override
    String issueRefreshToken(Identity identity, String audience) {
        if(getTypeForIdentity(identity) != TokenRequest.USER_TYPE) {
            throw new AuthException("Invalid identity type for refresh token")
        }

        Key key = Keys.hmacShaKeyFor(Decoders.BASE64.decode(propertiesProvider.getProperty("signingKey")))
        String type = TokenRequest.REFRESH_TYPE
        Map<String,?> claims = ["dbId": identity.id, "entityType": type, "targetAudience": audience ?: "trevorism.com"]
        if (identity.tenantGuid) {
            claims.put("tenant", identity.tenantGuid)
        }

        return Jwts.builder()
                .subject(identity.getIdentifer())
                .issuer("https://trevorism.com")
                .issuedAt(new Date())
                .expiration(Date.from(Instant.now().plusSeconds(ONE_DAY_IN_SECONDS)))
                .audience().add(REFRESH_AUDIENCE).and()
                .claims(claims)
                .signWith(key)
                .compressWith(Jwts.ZIP.GZIP)
                .compact()
    }

    @Override
    Claims validateRefreshToken(String refreshToken) {
        if (!refreshToken) {
            throw new AuthException("Missing refresh token")
        }
        Key key = Keys.hmacShaKeyFor(Decoders.BASE64.decode(propertiesProvider.getProperty("signingKey")))

        Claims claims
        try {
            claims = Jwts.parser()
                    .verifyWith(key)
                    .build()
                    .parseSignedClaims(refreshToken)
                    .payload
        } catch (Exception e) {
            log.debug("Refresh token rejected: ${e.message}")
            throw new AuthException("Invalid or expired refresh token")
        }

        if (claims.get("entityType", String) != TokenRequest.REFRESH_TYPE) {
            throw new AuthException("Invalid refresh token")
        }
        if (outlivesRefreshLifetime(claims)) {
            log.warn("Refused a refresh token for ${claims.subject} that outlives a day: issued ${claims.issuedAt?.toInstant()}, expires ${claims.expiration?.toInstant()}")
            throw new AuthException("Invalid refresh token")
        }
        return claims
    }

    static boolean outlivesRefreshLifetime(Claims claims) {
        if (!claims.issuedAt || !claims.expiration) {
            return true
        }
        return Duration.between(claims.issuedAt.toInstant(), claims.expiration.toInstant()) > LONGEST_REFRESH_LIFETIME
    }

    @Override
    String redeemRefreshToken(String refreshToken) {
        Claims claims = validateRefreshToken(refreshToken)

        String subject = claims.getSubject()
        String dbId = claims.get("dbId", String)
        String targetAudience = claims.get("targetAudience", String)
        String tenant = claims.get("tenant", String)

        TokenRequest tokenRequest = new TokenRequest(id: subject, type: TokenRequest.USER_TYPE, tenantGuid: tenant, audience: targetAudience)
        Identity identity = tenantUserService.getIdentity(tokenRequest)

        if (!identity) {
            throw new AuthException("Unable to load identity for refresh token")
        }

        if (identity.id != dbId || !belongsToTenant(identity, tenant)) {
            log.warn("Refused to redeem a refresh token issued to ${dbId}: it no longer resolves to that account")
            throw new AuthException("Unable to load identity for refresh token")
        }

        if (!identity.active) {
            throw new AuthException("Identity is not active for refresh token")
        }

        return issueToken(identity, targetAudience)
    }

    @Override
    String issueInternalToken(Identity identity, String audience, String tenantId) {
        Key key = Keys.hmacShaKeyFor(Decoders.BASE64.decode(propertiesProvider.getProperty("signingKey")))

        String aud = audience ?: "trevorism.com"
        String type = getTypeForIdentity(identity)
        Map claims = ["role": Roles.INTERNAL, "dbId": identity.id, "entityType": type]
        if (tenantId) {
            claims.put("tenant", tenantId)
        }
        if (identity.permissions != null) {
            claims.put("permissions", identity.permissions)
        }

        return Jwts.builder()
                .subject(identity.getIdentifer())
                .issuer("https://trevorism.com")
                .issuedAt(new Date())
                .expiration(Date.from(Instant.now().plusSeconds(TWO_HOURS_IN_SECONDS)))
                .audience().add(aud).and()
                .claims(claims)
                .signWith(key)
                .compressWith(Jwts.ZIP.GZIP)
                .compact()
    }

    @Override
    String issueTokenFromOauthProvider(SupportedOauth2Provider provider, Jws<Claims> claims, String tenantId) {
        String email = verifiedEmail(provider, claims.payload)
        Identity identity = tenantUserService.getIdentityByEmail(tenantId, email)
        if (!canSignIn(identity) || !belongsToTenant(identity, tenantId)) {
            log.warn("Refused a ${provider} sign in for tenant ${tenantId}: no single active account matches its email")
            throw new AuthException("Unable to issue token, no active account matches this sign in")
        }
        log.info("Issuing token for ${identity.id} from a ${provider} sign in")
        return issueToken(identity, null)
    }

    private static boolean canSignIn(Identity identity) {
        return identity?.active && identity.dateExpired && !HashUtils.isExpired(identity.dateExpired)
    }

    private static boolean belongsToTenant(Identity identity, String tenantGuid) {
        return !tenantGuid || identity.tenantGuid == tenantGuid
    }

    private static String verifiedEmail(SupportedOauth2Provider provider, Claims claims) {
        String email = claims.get("email", String)
        if (!email) {
            throw new AuthException("Unable to issue token, the sign in carries no email")
        }
        if (provider == SupportedOauth2Provider.Google && String.valueOf(claims.get("email_verified")) != "true") {
            throw new AuthException("Unable to issue token, the sign in email is not verified")
        }
        return email.toLowerCase()
    }

    private static String getTypeForIdentity(Identity identity) {
        return identity instanceof User ? TokenRequest.USER_TYPE : TokenRequest.APP_TYPE
    }
}
