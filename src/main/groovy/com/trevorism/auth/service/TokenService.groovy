package com.trevorism.auth.service

import com.trevorism.auth.model.Identity
import com.trevorism.ClaimProperties
import com.trevorism.auth.model.InternalTokenRequest
import com.trevorism.auth.model.SupportedOauth2Provider
import com.trevorism.auth.model.TokenRequest
import groovy.transform.TypeChecked
import io.jsonwebtoken.Claims
import io.jsonwebtoken.Jws
import io.micronaut.security.authentication.Authentication

@TypeChecked
interface TokenService {

    Identity getValidatedIdentity(TokenRequest tokenRequest)
    String issueToken(Identity identity, String audience)
    String issueRefreshToken(Identity identity, String audience)
    String redeemRefreshToken(String refreshToken)
    Claims validateRefreshToken(String refreshToken)
    String issueInternalToken(Identity identity, String audience, String tenantId)
    String issueTokenFromOauthProvider(SupportedOauth2Provider provider, Jws<Claims> claims, String tenantId)
    String issueCanaryToken(String subject)
    String exchangeForAuthServiceToken(Authentication caller, String tenantId, String audience)
}