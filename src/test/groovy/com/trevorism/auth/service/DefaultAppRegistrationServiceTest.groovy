package com.trevorism.auth.service

import com.trevorism.auth.bean.TenantTokenSecureHttpClientProvider
import com.trevorism.auth.errors.AuthException
import com.trevorism.auth.model.TokenRequest
import com.trevorism.data.Repository
import com.trevorism.data.model.filtering.ComplexFilter
import com.trevorism.data.model.filtering.SimpleFilter
import com.trevorism.data.model.paging.PageRequest
import com.trevorism.data.model.sorting.ComplexSort
import com.trevorism.auth.model.App
import com.trevorism.auth.model.SaltedPassword
import com.trevorism.data.model.sorting.Sort
import com.trevorism.https.SecureHttpClient
import com.trevorism.secure.Roles
import io.micronaut.security.authentication.Authentication
import io.micronaut.security.utils.SecurityService
import org.junit.jupiter.api.Test

import java.time.Instant
import java.time.temporal.ChronoUnit

import static org.junit.jupiter.api.Assertions.assertThrows

class DefaultAppRegistrationServiceTest {

    @Test
    void testListRegisteredApps() {
        DefaultAppRegistrationService service = new DefaultAppRegistrationService(recordingProvider(), callerIn(null))
        service.repository = new TestAppRepository()
        def list = service.listRegisteredApps()
        assert list
        assert list[0]
        assert list[0].id
        assert list[0].clientId
        assert list[0].identifer
        assert list[0].active
        assert list[0].dateCreated
        assert list[0].dateExpired
    }

    @Test
    void testGetRegisteredApp() {
        DefaultAppRegistrationService service = new DefaultAppRegistrationService(recordingProvider(), callerIn(null))
        service.repository = new TestAppRepository()
        assert service.getRegisteredApp("5721612393381888")
        assert !service.getRegisteredApp("4")
    }

    @Test
    void testRemoveRegisteredApp() {
        DefaultAppRegistrationService service = new DefaultAppRegistrationService(recordingProvider(), callerIn(null))
        service.repository = new TestAppRepository()
        assert service.removeRegisteredApp("5721612393381888", caller(Roles.ADMIN, null))
        assert !service.removeRegisteredApp("4", caller(Roles.ADMIN, null))
    }

    @Test
    void testAnAppCannotRemoveAnApp() {
        List<String> removed = []
        DefaultAppRegistrationService service = serviceRemovingInto(removed)

        assertThrows(AuthException) { service.removeRegisteredApp("app-1", caller(Roles.SYSTEM, null)) }
        assertThrows(AuthException) { service.removeRegisteredApp("app-1", caller(Roles.SYSTEM, "t1")) }
        assert removed.isEmpty()
    }

    @Test
    void testAnAppCannotRegisterAnAppOrRotateItsSecret() {
        DefaultAppRegistrationService service = new DefaultAppRegistrationService(recordingProvider(), callerIn(null))
        service.repository = new TestAppRepository()
        App existing = new App(id: "5721612393381888", clientId: "fc64fb13-216d-4592-8bc9-79f087e14f9a")

        assertThrows(AuthException) { service.registerApp(new App(appName: "another"), caller(Roles.SYSTEM, null)) }
        assertThrows(AuthException) { service.generateClientSecret(existing, caller(Roles.SYSTEM, null)) }
    }

    @Test
    void testAPlatformAdministratorRemovesAnApp() {
        List<String> removed = []

        serviceRemovingInto(removed).removeRegisteredApp("app-1", caller(Roles.ADMIN, null))

        assert removed == ["app-1"]
    }

    @Test
    void testATenantAdminRemovesAnAppWhoseRecordNamesNoTenant() {
        List<String> removed = []

        serviceRemovingInto(removed).removeRegisteredApp("app-1", caller(Roles.TENANT_ADMIN, "t1"))

        assert removed == ["app-1"]
    }

    private static DefaultAppRegistrationService serviceRemovingInto(List<String> removed) {
        DefaultAppRegistrationService service = new DefaultAppRegistrationService(recordingProvider(), callerIn(null))
        service.repository = [
                get   : { String id -> new App(id: id, clientId: "client-" + id) },
                delete: { String id ->
                    removed << id
                    return new App(id: id)
                }
        ] as Repository<App>
        return service
    }

    private static Authentication caller(String role, String tenant) {
        Map attributes = tenant ? [tenant: tenant] : [:]
        return [getRoles: { [role] }, getAttributes: { attributes }] as Authentication
    }

    @Test
    void testRegisterApp() {
        DefaultAppRegistrationService service = new DefaultAppRegistrationService(recordingProvider(), callerIn(null))
        service.repository = new TestAppRepository()
        App app = new App(appName: "firstAppTest")

        App registered = service.registerApp(app, [getRoles: { -> [Roles.ADMIN]}, getAttributes: { -> [:]}] as Authentication)

        assert registered.active
        assert registered.dateCreated
        assert registered.dateExpired
        assert registered.clientId
    }

    @Test
    void testGenerateClientSecretAndValidateIt() {
        def testRepo = new TestAppRepository()
        DefaultAppRegistrationService service = new DefaultAppRegistrationService(recordingProvider(), callerIn(null))
        service.repository = testRepo
        int lookups = 0
        service.metaClass.getIdentity = { String identifier ->
            lookups++
            return testRepo.list()[0] as App
        }
        service.generateTokenSecureHttpClientProvider = [getSecureHttpClient: { x -> [post: {}] as SecureHttpClient}] as TenantTokenSecureHttpClientProvider
        String secret = service.generateClientSecret(new App(id: "5721612393381888", clientId: "fc64fb13-216d-4592-8bc9-79f087e14f9a"), [getRoles: { -> [Roles.ADMIN]}, getAttributes: { -> [:]}] as Authentication)
        App authenticated = service.authenticate(new TokenRequest([id:"fc64fb13-216d-4592-8bc9-79f087e14f9a", password:secret])) as App
        assert authenticated.clientId == "fc64fb13-216d-4592-8bc9-79f087e14f9a"
        assert lookups == 1
        assert !testRepo.sp.password.startsWith("pbkdf2_sha512")
    }

    @Test
    void testValidateApp() {
        DefaultAppRegistrationService service = new DefaultAppRegistrationService(recordingProvider(), callerIn(null))
        service.repository = new TestAppRepository()
        assert service.validateApp(new App(id: "5721612393381888", clientId: "fc64fb13-216d-4592-8bc9-79f087e14f9a"))
    }

    @Test
    void testValidateAppWithBadId() {
        DefaultAppRegistrationService service = new DefaultAppRegistrationService(recordingProvider(), callerIn(null))
        service.repository = new TestAppRepository()
        assertThrows(RuntimeException, () -> service.validateApp(new App(id: "2", clientId: "fc64fb13-216d-4592-8bc9-79f087e14f9a")))
    }

    @Test
    void testValidateAppWithBadClientId() {
        DefaultAppRegistrationService service = new DefaultAppRegistrationService(recordingProvider(), callerIn(null))
        service.repository = new TestAppRepository()
        assertThrows(RuntimeException, () -> service.validateApp(new App(id: "5721612393381888", clientId: "7")))
    }

    @Test
    void testGetIdentity() {
        DefaultAppRegistrationService service = new DefaultAppRegistrationService(recordingProvider(), callerIn(null))
        service.repository = new TestAppRepository()
        assert service.getIdentity("fc64fb13-216d-4592-8bc9-79f087e14f9a")
        assert !service.getIdentity("123")
    }

    class TestAppRepository implements Repository<App>{

        SaltedPassword sp = new SaltedPassword()

        @Override
        List<App> all() {
            return list()
        }

        @Override
        List<App> list() {
            return [new App(id:1, appName: "test", clientId: "fc64fb13-216d-4592-8bc9-79f087e14f9a", active: true,
                    dateCreated: new Date(),
                    dateExpired: Date.from(Instant.now().plus(365, ChronoUnit.DAYS)),
                    salt: sp.salt, clientSecret: sp.password)]
        }


        @Override
        App get(String s) {
            if(s == "5721612393381888"){
                return new App(id: "5721612393381888", clientId: "fc64fb13-216d-4592-8bc9-79f087e14f9a")
            }
            return null
        }

        @Override
        App create(App app) {
            return app
        }

        @Override
        App update(String s, App app) {
            sp = new SaltedPassword(app.salt, app.clientSecret)
            return app
        }

        @Override
        App delete(String s) {
            if(s == "5721612393381888"){
                return new App(id: "5721612393381888", clientId: "fc64fb13-216d-4592-8bc9-79f087e14f9a")
            }
            return null
        }

        @Override
        void ping() {

        }

        @Override
        List<App> filter(ComplexFilter complexFilter) {
            if(complexFilter?.simpleFilters?.get(0).value == "fc64fb13-216d-4592-8bc9-79f087e14f9a")
                return list()
            return []
        }

        @Override
        List<App> filter(SimpleFilter simpleFilter) {
            if(simpleFilter.value == "fc64fb13-216d-4592-8bc9-79f087e14f9a")
                return list()
            return []
        }

        @Override
        List<App> page(PageRequest pageRequest) {
            return list()
        }

        @Override
        List<App> sort(ComplexSort complexSort) {
            return list()
        }

        @Override
        List<App> sort(Sort sort) {
            return list()
        }
    }

    @Test
    void testAppsAreReadWithAuthsOwnTokenForTheCallersTenant() {
        List<String> tenants = []
        new DefaultAppRegistrationService(recordingProvider(tenants), callerIn("t1"))
        new DefaultAppRegistrationService(recordingProvider(tenants), callerIn(null))
        assert tenants == ["t1", null]
    }

    private static TenantTokenSecureHttpClientProvider recordingProvider(List<String> tenants = []) {
        return { String tenantId ->
            tenants << tenantId
            return {} as SecureHttpClient
        } as TenantTokenSecureHttpClientProvider
    }

    private static SecurityService callerIn(String tenant) {
        Authentication authentication = [getAttributes: { tenant ? [tenant: tenant] : [:] }] as Authentication
        return [getAuthentication: { -> Optional.of(authentication) }] as SecurityService
    }
}
