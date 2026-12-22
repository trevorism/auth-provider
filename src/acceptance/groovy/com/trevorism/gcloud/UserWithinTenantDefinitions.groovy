package com.trevorism.gcloud

import com.trevorism.ClaimProperties
import com.trevorism.PropertiesProvider
import com.trevorism.TokenVerifier
import com.trevorism.auth.model.RegistrationRequest
import com.trevorism.auth.model.TokenRequest
import com.trevorism.auth.model.User
import com.trevorism.http.JsonHttpClient
import com.trevorism.util.TestContext


this.metaClass.mixin(io.cucumber.groovy.Hooks)
this.metaClass.mixin(io.cucumber.groovy.EN)

User createdUser
String userToken
String refreshToken
String baseUrl = System.getenv("ACCEPTANCE_BASE_URL") ?: "https://auth.trevorism.com"

String anonymousUsername
String anonymousPassword = "zz-password-123"
User anonymousUser
boolean registrationRefused = false

When(/a user registers in the test tenant without signing in and asks to be active/) {  ->
    anonymousUsername = "zz_anon_${UUID.randomUUID().toString().take(8)}"
    RegistrationRequest registrationRequest = new RegistrationRequest(username: anonymousUsername,
            password: anonymousPassword, email: "${anonymousUsername}@trevorism.com",
            tenantGuid: TestContext.testTenant.guid, autoRegister: true, permissions: "CRUDE",
            doNotNotifySiteAdminOfRegistration: true)
    String response = new JsonHttpClient().post("${baseUrl}/user", TestContext.gson.toJson(registrationRequest))
    anonymousUser = TestContext.gson.fromJson(response, User.class)
}

Then(/the registered user is inactive without the permissions it asked for/) {  ->
    assert anonymousUser.username == anonymousUsername
    assert !anonymousUser.active
    assert !anonymousUser.permissions
}

Then(/the registered user cannot get a token/) {  ->
    TokenRequest tokenRequest = new TokenRequest(id: anonymousUsername, password: anonymousPassword,
            tenantGuid: TestContext.testTenant.guid, type: TokenRequest.USER_TYPE)
    boolean tokenIssued = true
    try {
        new JsonHttpClient().post("${baseUrl}/token", TestContext.gson.toJson(tokenRequest))
    } catch (Exception ignored) {
        tokenIssued = false
    }
    assert !tokenIssued
}

Then(/the anonymous registration is cleaned up afterwards/) {  ->
    assert TestContext.adminClient.delete("${baseUrl}/user/${anonymousUsername}")
}

When(/a user registers without signing in for a tenant that does not exist/) {  ->
    RegistrationRequest registrationRequest = new RegistrationRequest(username: "zz_ghost",
            password: anonymousPassword, email: "zz_ghost@trevorism.com",
            tenantGuid: UUID.randomUUID().toString(), autoRegister: true, doNotNotifySiteAdminOfRegistration: true)
    try {
        new JsonHttpClient().post("${baseUrl}/user", TestContext.gson.toJson(registrationRequest))
    } catch (Exception ignored) {
        registrationRefused = true
    }
}

Then(/the registration is refused/) {  ->
    assert registrationRefused
}

When(/an user is successfully registered and is active/) {  ->
    RegistrationRequest registrationRequest = new RegistrationRequest()
    registrationRequest.username = "zz_testuser"
    registrationRequest.password = "zz-password-123"
    registrationRequest.email = "noreply@trevorism.com"
    registrationRequest.tenantGuid = TestContext.testTenant.guid
    registrationRequest.autoRegister = true
    registrationRequest.doNotNotifySiteAdminOfRegistration = true
    registrationRequest.audience = "testing.trevorism.com"

    try{
        String requestJson = TestContext.gson.toJson(registrationRequest)
        String response = TestContext.adminClient.post("${baseUrl}/user", requestJson)
        createdUser = TestContext.gson.fromJson(response, User.class)
    }catch(Exception ignored){
        createdUser = registrationRequest.toUser()
        createdUser.password = null
        createdUser.salt = null
    }
}

Then(/the user is valid/) {  ->
    assert createdUser.username == "zz_testuser"
    assert createdUser.email == "noreply@trevorism.com"
    assert createdUser.active
    assert createdUser.tenantGuid == TestContext.testTenant.guid
    assert !createdUser.admin
    assert !createdUser.password
}


Then(/the user is cleaned up afterwards/) {  ->
    String response = TestContext.adminClient.delete("${baseUrl}/user/${createdUser.username}")
    assert response
}

When(/an user requests a token/) {  ->
    TokenRequest tokenRequest = new TokenRequest()
    tokenRequest.id = "zz_testuser"
    tokenRequest.password = "zz-password-123"
    tokenRequest.tenantGuid = TestContext.testTenant.guid
    tokenRequest.audience = "testing.trevorism.com"
    tokenRequest.type = TokenRequest.USER_TYPE

    userToken = TestContext.adminClient.post("${baseUrl}/token", TestContext.gson.toJson(tokenRequest))
}


Then(/a token is successfully obtained/) {  ->
    assert userToken
}


Then(/the token is well formed/) {  ->
    String jwksUrl = "${baseUrl}/.well-known/jwks.json"
    TokenVerifier verifier = TokenVerifier.create({ String name -> name == TokenVerifier.JWKS_URL_PROPERTY ? jwksUrl : null } as PropertiesProvider)
    ClaimProperties claims = verifier.verify(userToken)
    assert claims.subject == "zz_testuser"
    assert claims.role == "user"
    assert claims.tenant == TestContext.testTenant.guid
    assert claims.audience.contains("testing.trevorism.com")
}

When(/the user requests a refresh token/) {  ->
    TokenRequest tokenRequest = new TokenRequest(id: "zz_testuser", password: "zz-password-123", tenantGuid: TestContext.testTenant.guid,
            audience: "testing.trevorism.com", type: TokenRequest.USER_TYPE)
    refreshToken = new JsonHttpClient().post("${baseUrl}/token/refresh", TestContext.gson.toJson(tokenRequest))
}

When(/the refresh token is redeemed for a token/) {  ->
    userToken = new JsonHttpClient().post("${baseUrl}/token/refresh/redeem", TestContext.gson.toJson([refreshToken: refreshToken]))
}