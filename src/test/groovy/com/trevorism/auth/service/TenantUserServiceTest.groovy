package com.trevorism.auth.service

import com.trevorism.auth.bean.TenantTokenSecureHttpClientProvider
import com.trevorism.auth.errors.AuthException
import com.trevorism.auth.errors.CredentialStoreException
import com.trevorism.auth.model.RegistrationRequest
import com.trevorism.auth.model.TokenRequest
import com.trevorism.auth.model.User
import com.trevorism.data.Repository
import com.trevorism.data.model.filtering.SimpleFilter
import com.trevorism.https.SecureHttpClient
import org.junit.jupiter.api.Test

import static org.junit.jupiter.api.Assertions.assertThrows

class TenantUserServiceTest {

    @Test
    void testValidateUser() {
        TenantUserService service = new TenantAwareUserService()
        def repository = new DefaultUserCredentialServiceTest.TestUserRepository()
        assertThrows(AuthException, () -> service.validateRegistration(repository, null))
        assertThrows(AuthException, () -> service.validateRegistration(repository, new RegistrationRequest()))
        assertThrows(AuthException, () -> service.validateRegistration(repository, new RegistrationRequest(username: "tester", password: "TESTer", email: "blah")))
        assertThrows(AuthException, () -> service.validateRegistration(repository, new RegistrationRequest(username: "tester", password: "TESTer", email: "3.2.1.3.45.21.1.232@gmail.com")))
        assertThrows(AuthException, () -> service.validateRegistration(repository, new RegistrationRequest(username: "te", password: "TESTer", email: "test@trevorism.com")))
        assertThrows(AuthException, () -> service.validateRegistration(repository, new RegistrationRequest(username: "tester", password: "TESTe", email: "test@trevorism.com")))
        assert service.validateRegistration(repository, new RegistrationRequest(username: "tester", password: "TESTer", email: "testz@trevorism.com"))
        assert service.validateRegistration(repository, new RegistrationRequest(username: "tester", password: "TESTer", email: "3.21.3.45@gmail.com"))
        assert service.validateRegistration(repository, new RegistrationRequest(username: "test123", password: "testPassword", email: "testx@trevorism.com"))
    }

    @Test
    void testValidateCredentials() {
        TenantUserService service = serviceReading(new DefaultUserCredentialServiceTest.TestUserRepository())

        assert !service.authenticate(new TokenRequest(id: "test", password: "123"))
    }


    @Test
    void testValidateCredentials_InvalidPassword() {
        TenantUserService service = serviceReading(new DefaultUserCredentialServiceTest.TestUserRepository())

        assert !service.authenticate(new TokenRequest(id: "test", password: "failPass"))
    }

    @Test
    void testValidateCredentials_MissingValues() {
        TenantUserService service = new TenantAwareUserService()
        assert !service.authenticate(new TokenRequest())
    }

    @Test
    void testValidateCredentialsSurfacesAnUnreadableCredentialStore() {
        TenantUserService service = serviceReading(
                [filter: { SimpleFilter f -> throw new IllegalStateException("datastore down") }] as Repository<User>)

        assertThrows(CredentialStoreException) {
            service.authenticate(new TokenRequest(id: "test", password: "123"))
        }
    }

    private static TenantAwareUserService serviceReading(Repository<User> repository) {
        TenantAwareUserService service = new TenantAwareUserService() {
            @Override
            protected Repository<User> createUserRepository(String tenantGuid) {
                return repository
            }
        }
        service.generateTokenSecureHttpClientProvider =
                { String tenantId -> {} as SecureHttpClient } as TenantTokenSecureHttpClientProvider
        return service
    }

}
