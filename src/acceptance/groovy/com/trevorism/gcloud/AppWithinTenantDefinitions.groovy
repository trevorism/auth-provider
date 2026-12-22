package com.trevorism.gcloud

import com.trevorism.auth.model.App
import com.trevorism.auth.model.ForgotPasswordRequest
import com.trevorism.auth.model.InternalTokenRequest
import com.trevorism.auth.model.TokenRequest
import com.trevorism.auth.model.User
import com.trevorism.http.HttpClient
import com.trevorism.http.JsonHttpClient
import com.trevorism.http.util.InvalidRequestException
import com.trevorism.https.AppClientSecureHttpClient
import com.trevorism.https.SecureHttpClient
import com.trevorism.util.AdminUserSecureHttpClient
import com.trevorism.util.DecryptionRequest
import com.trevorism.util.Tenant
import com.trevorism.util.TestContext

import java.util.zip.GZIPInputStream

this.metaClass.mixin(io.cucumber.groovy.Hooks)
this.metaClass.mixin(io.cucumber.groovy.EN)

HttpClient httpClient = new JsonHttpClient()
SecureHttpClient appClientSecureHttpClient = new AppClientSecureHttpClient()
App createdApp
String clientSecret
String clientSecret2
String tenantAppToken
String internalToken
int internalTokenRefusalStatus
int authServiceTokenStatus
boolean resetAccepted
int resetRefusalStatus
String baseUrl = System.getenv("ACCEPTANCE_BASE_URL") ?: "https://auth.trevorism.com"

Given(/the auth test tenant is registered/) { ->
    String jsonArr = appClientSecureHttpClient.get("https://tenant.auth.trevorism.com/tenant")
    def list = TestContext.gson.fromJson(jsonArr, List.class)
    TestContext.testTenant = list.find { it.name == "auth_acceptance_tests" } as Tenant
    assert TestContext.testTenant
}

Given(/an auth test tenant admin user is registered/) { ->
    DecryptionRequest decryptionRequest = new DecryptionRequest(payload: "+wSPLFuzP229Pf9a2GYf+rnJf9H/hNNC", key: appClientSecureHttpClient.obtainTokenStrategy.clientId)
    String password = appClientSecureHttpClient.post("https://encryption.project.trevorism.com/crypt/decryption", TestContext.gson.toJson(decryptionRequest))
    TestContext.adminClient = new AdminUserSecureHttpClient(httpClient, password, TestContext.testTenant.guid, "testing.trevorism.com")
    String tenantAdminJson = TestContext.adminClient.get("${baseUrl}/user/me")
    User tenantAdminUser = TestContext.gson.fromJson(tenantAdminJson, User.class)
    assert tenantAdminUser
    assert tenantAdminUser.active
    assert tenantAdminUser.admin
    assert tenantAdminUser.tenantGuid == TestContext.testTenant.guid
}

When(/an app is registered with a clientId/) { ->
    App app = new App(appName: "zz_TestApp", tenantGuid: TestContext.testTenant.guid)
    String json = TestContext.gson.toJson(app)
    String responseJson = TestContext.adminClient.post("${baseUrl}/app", json)
    createdApp = TestContext.gson.fromJson(responseJson, App.class)
}

Then(/an app is successfully registered with a clientId/) { ->
    assert createdApp
    assert createdApp.id
    assert createdApp.clientId
    assert createdApp.appName == "zz_TestApp"
    assert createdApp.active
    assert createdApp.tenantGuid == TestContext.testTenant.guid
    assert !createdApp.clientSecret
}


Then(/the app is cleaned up afterwards/) { ->
    TestContext.adminClient.delete("${baseUrl}/app/${createdApp.id}")
}

When(/a client secret is requested for the registered app/) { ->
    clientSecret = TestContext.adminClient.put("${baseUrl}/app/${createdApp.clientId}/secret", "{}")
}


Then(/a client secret is successfully generated for the app/) { ->
    assert clientSecret
}


When(/a client secret is requested to be updated for the registered app/) { ->
    clientSecret2 = TestContext.adminClient.put("${baseUrl}/app/${createdApp.clientId}/secret", "{}")
}


Then(/a client secret is successfully updated for the app/) { ->
    assert clientSecret2
    assert clientSecret != clientSecret2
}

Given(/the registered app obtains a token/) { ->
    TokenRequest tokenRequest = new TokenRequest(id: createdApp.clientId, password: clientSecret,
            tenantGuid: TestContext.testTenant.guid, type: TokenRequest.APP_TYPE)
    tenantAppToken = httpClient.post("${baseUrl}/token", TestContext.gson.toJson(tokenRequest))
    assert tenantAppToken
}

When(/the registered app requests an internal token for another tenant/) { ->
    InternalTokenRequest internalTokenRequest = new InternalTokenRequest(subject: "zz_internal", tenantId: UUID.randomUUID().toString())
    try {
        httpClient.post("${baseUrl}/token/internal", TestContext.gson.toJson(internalTokenRequest), ["Authorization": "Bearer ${tenantAppToken}".toString()])
    } catch (InvalidRequestException e) {
        internalTokenRefusalStatus = e.statusCode
    }
}

Then(/the internal token is refused/) { ->
    assert internalTokenRefusalStatus == 400
}

When(/the registered app requests an auth service token/) { ->
    try {
        httpClient.post("${baseUrl}/token/auth-service", "{}", ["Authorization": "Bearer ${tenantAppToken}".toString()])
        authServiceTokenStatus = 200
    } catch (InvalidRequestException e) {
        authServiceTokenStatus = e.statusCode
    }
}

Then(/the auth service token is refused/) { ->
    assert authServiceTokenStatus in [400, 403]
}

When(/the registered app requests an internal token without naming a tenant/) { ->
    InternalTokenRequest internalTokenRequest = new InternalTokenRequest(subject: "zz_internal")
    internalToken = httpClient.post("${baseUrl}/token/internal", TestContext.gson.toJson(internalTokenRequest), ["Authorization": "Bearer ${tenantAppToken}".toString()]).value
}

Then(/the internal token is for the tenant of the app/) { ->
    byte[] compressedClaims = Base64.urlDecoder.decode(internalToken.tokenize(".")[1])
    Map claims = TestContext.gson.fromJson(new GZIPInputStream(new ByteArrayInputStream(compressedClaims)).text, Map)
    assert claims.role == "internal"
    assert claims.tenant == TestContext.testTenant.guid
}
When(/a password reset is requested without a token/) { ->
    resetAccepted = false
    resetRefusalStatus = 0
    String body = TestContext.gson.toJson(new ForgotPasswordRequest(username: "zz_nobody", tenantGuid: UUID.randomUUID().toString()))
    try {
        httpClient.post("${baseUrl}/user/reset", body)
        resetAccepted = true
    } catch (InvalidRequestException e) {
        resetRefusalStatus = e.statusCode
    }
}

When(/^the internal token is used to reset the password of an unknown user in (its own|another) tenant$/) { String whichTenant ->
    resetAccepted = false
    resetRefusalStatus = 0
    String tenantGuid = whichTenant == "its own" ? TestContext.testTenant.guid : UUID.randomUUID().toString()
    String body = TestContext.gson.toJson(new ForgotPasswordRequest(username: "zz_nobody", tenantGuid: tenantGuid))
    try {
        httpClient.post("${baseUrl}/user/reset", body, ["Authorization": "Bearer ${internalToken}".toString()])
        resetAccepted = true
    } catch (InvalidRequestException e) {
        resetRefusalStatus = e.statusCode
    }
}

Then(/the password reset is accepted/) { ->
    assert resetAccepted
}

Then(/^the password reset is refused with status (\d+)$/) { int status ->
    assert !resetAccepted
    assert resetRefusalStatus == status
}
