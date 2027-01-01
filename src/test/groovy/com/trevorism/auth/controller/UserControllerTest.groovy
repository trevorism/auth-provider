package com.trevorism.auth.controller

import com.trevorism.auth.errors.AuthException
import com.trevorism.auth.errors.CredentialStoreException
import com.trevorism.auth.model.ChangePasswordRequest
import com.trevorism.auth.model.ForgotPasswordRequest
import com.trevorism.auth.model.RegistrationRequest
import com.trevorism.auth.model.User
import com.trevorism.auth.service.TenantAwareUserService
import com.trevorism.auth.service.UserService
import com.trevorism.secure.Roles
import io.micronaut.http.HttpStatus
import io.micronaut.http.exceptions.HttpStatusException
import io.micronaut.security.authentication.Authentication
import org.junit.jupiter.api.Test

import static org.junit.jupiter.api.Assertions.assertThrows

class UserControllerTest {

    @Test
    void testChangePasswordReportsTheServiceRefusal() {
        UserController controller = controllerThatChangesPasswords { ChangePasswordRequest request -> false }

        assert !controller.changePassword(new ChangePasswordRequest(username: "alice",
                currentPassword: "wrong", desiredPassword: "secret2", tenantGuid: "guid-1"))
    }

    @Test
    void testChangePasswordReportsSuccess() {
        List<ChangePasswordRequest> requests = []
        UserController controller = controllerThatChangesPasswords { ChangePasswordRequest request ->
            requests << request
            return true
        }

        assert controller.changePassword(new ChangePasswordRequest(username: "alice",
                currentPassword: "secret1", desiredPassword: "secret2", tenantGuid: "guid-1"))
        assert requests[0].tenantGuid == "guid-1"
    }

    @Test
    void testChangePasswordReportsAFailureFromTheDatastore() {
        UserController controller = controllerThatChangesPasswords { ChangePasswordRequest request ->
            throw new RuntimeException("datastore is unreachable")
        }

        assert !controller.changePassword(new ChangePasswordRequest(username: "alice"))
    }

    @Test
    void testChangePasswordSurfacesAnUnreadableCredentialStore() {
        UserController controller = controllerThatChangesPasswords { ChangePasswordRequest request ->
            throw new CredentialStoreException("Unable to read user credentials")
        }

        assertThrows(CredentialStoreException) {
            controller.changePassword(new ChangePasswordRequest(username: "alice"))
        }
    }

    @Test
    void testResetPasswordSurfacesAnUnreadableCredentialStore() {
        UserController controller = new UserController()
        controller.tenantAwareUserService = new TenantAwareUserService() {
            @Override
            User forgotPassword(ForgotPasswordRequest forgotPasswordRequest) {
                throw new CredentialStoreException("Unable to read user credentials")
            }
        }

        assertThrows(CredentialStoreException) {
            controller.resetPassword(new ForgotPasswordRequest(username: "alice", tenantGuid: "t1"), callerInTenant("t1"))
        }
    }

    @Test
    void testRegistrationHandsTheCallerToTheService() {
        List<List> calls = []
        UserController controller = controllerThatRegisters(calls)
        Authentication caller = [getRoles: { [Roles.SYSTEM] }, getAttributes: { [:] }] as Authentication
        RegistrationRequest request = new RegistrationRequest(username: "alice", tenantGuid: "guid-1", autoRegister: true)

        controller.registerUser(request, caller)

        assert calls == [[request, caller]]
    }

    @Test
    void testAnonymousRegistrationReachesTheServiceWithoutACaller() {
        List<List> calls = []
        UserController controller = controllerThatRegisters(calls)
        RegistrationRequest request = new RegistrationRequest(username: "alice", tenantGuid: "guid-1", autoRegister: true)

        controller.registerUser(request, null)

        assert calls == [[request, null]]
    }

    @Test
    void testResetPasswordFromPlatformCallerOutsideTenants() {
        List<ForgotPasswordRequest> resets = []
        ForgotPasswordRequest request = new ForgotPasswordRequest(username: "alice", tenantGuid: "t1")

        assert controllerThatResets(resets).resetPassword(request, callerInTenant(null))
        assert resets == [request]
    }

    @Test
    void testResetPasswordFromCallerInTheSameTenant() {
        List<ForgotPasswordRequest> resets = []
        ForgotPasswordRequest request = new ForgotPasswordRequest(username: "alice", tenantGuid: "t1")

        assert controllerThatResets(resets).resetPassword(request, callerInTenant("t1"))
        assert resets == [request]
    }

    @Test
    void testResetPasswordFromCallerInAnotherTenantIsRefused() {
        List<ForgotPasswordRequest> resets = []
        ForgotPasswordRequest request = new ForgotPasswordRequest(username: "alice", tenantGuid: "t2")

        assertThrows(AuthException, () -> controllerThatResets(resets).resetPassword(request, callerInTenant("t1")))
        assert resets.isEmpty()
    }

    @Test
    void testResetPasswordForUnknownUserReturnsFalse() {
        UserController controller = new UserController()
        controller.tenantAwareUserService = new TenantAwareUserService() {
            @Override
            User forgotPassword(ForgotPasswordRequest forgotPasswordRequest) {
                throw new AuthException("Unable to locate user")
            }
        }

        assert !controller.resetPassword(new ForgotPasswordRequest(username: "nobody"), callerInTenant(null))
    }

    @Test
    void testAPlatformAppCannotDeleteAPlatformAccount() {
        List<String> deleted = []

        assertThrows(AuthException, () -> controllerThatDeletes(deleted).removeUser("alice", caller(Roles.SYSTEM, null)))
        assert deleted.isEmpty()
    }

    @Test
    void testAPlatformAdministratorDeletesAPlatformAccount() {
        List<String> deleted = []

        controllerThatDeletes(deleted).removeUser("alice", caller(Roles.ADMIN, null))

        assert deleted == ["id-alice"]
    }

    @Test
    void testATenantAdminDeletesAccountsInTheirTenant() {
        List<String> deleted = []

        controllerThatDeletes(deleted).removeUser("alice", caller(Roles.TENANT_ADMIN, "t1"))

        assert deleted == ["id-alice"]
    }

    @Test
    void testRemovingAMissingUserIsNotFound() {
        UserController controller = new UserController()
        controller.passThruUserService = [getIdentity: { String username -> null }] as UserService

        HttpStatusException notFound = assertThrows(HttpStatusException, () -> controller.removeUser("ghost", caller(Roles.ADMIN, null)))

        assert notFound.status == HttpStatus.NOT_FOUND
    }

    @Test
    void testCurrentUserWithoutAnAccountIsNotFound() {
        UserController controller = new UserController()
        controller.tenantAwareUserService = new TenantAwareUserService() {
            @Override
            User getCurrentUser(Authentication authentication) {
                return null
            }
        }

        HttpStatusException notFound = assertThrows(HttpStatusException, () -> controller.getCurrentUser(callerWithId(Roles.USER, "42")))

        assert notFound.status == HttpStatus.NOT_FOUND
    }

    @Test
    void testAUserReadsTheirOwnAccount() {
        List<String> reads = []

        User user = controllerThatReads(reads).getUser(42L, callerWithId(Roles.USER, "42"))

        assert user.id == "42"
        assert reads == ["42"]
    }

    @Test
    void testAUserCannotReadAnotherAccount() {
        List<String> reads = []

        assertThrows(AuthException, () -> controllerThatReads(reads).getUser(43L, callerWithId(Roles.USER, "42")))
        assert reads.isEmpty()
    }

    @Test
    void testAdministratorsReadAnyAccount() {
        [Roles.ADMIN, Roles.TENANT_ADMIN].each { String role ->
            List<String> reads = []

            controllerThatReads(reads).getUser(43L, callerWithId(role, "42"))

            assert reads == ["43"]
        }
    }

    @Test
    void testAppsCannotReadAnotherAccount() {
        List<String> reads = []

        assertThrows(AuthException) {
            controllerThatReads(reads).getUser(43L, callerWithId(Roles.SYSTEM, "42"))
        }
        assert reads.isEmpty()
    }

    @Test
    void testAppsCannotListAccounts() {
        UserController controller = new UserController()
        controller.passThruUserService = [listUsers: { -> [new User(id: "1")] }] as UserService

        assertThrows(AuthException) {
            controller.listUsers(callerWithId(Roles.SYSTEM, "42"))
        }
        assert controller.listUsers(callerWithId(Roles.TENANT_ADMIN, "42")).size() == 1
    }

    private static UserController controllerThatReads(List<String> reads) {
        UserController controller = new UserController()
        controller.passThruUserService = [getUser: { String id ->
            reads << id
            return new User(id: id)
        }] as UserService
        return controller
    }

    private static Authentication callerWithId(String role, String id) {
        return [getRoles: { [role] }, getAttributes: { [id: id] }] as Authentication
    }

    private static UserController controllerThatDeletes(List<String> deleted) {
        UserController controller = new UserController()
        controller.passThruUserService = [
                getIdentity: { String username -> new User(id: "id-" + username, username: username) },
                deleteUser : { String id ->
                    deleted << id
                    return new User(id: id)
                }
        ] as UserService
        return controller
    }

    private static Authentication caller(String role, String tenant) {
        Map attributes = tenant ? [tenant: tenant] : [:]
        return [getRoles: { [role] }, getAttributes: { attributes }] as Authentication
    }

    private static UserController controllerThatResets(List<ForgotPasswordRequest> resets) {
        UserController controller = new UserController()
        controller.tenantAwareUserService = new TenantAwareUserService() {
            @Override
            User forgotPassword(ForgotPasswordRequest forgotPasswordRequest) {
                resets << forgotPasswordRequest
                return new User(username: forgotPasswordRequest.username)
            }
        }
        return controller
    }

    private static Authentication callerInTenant(String tenant) {
        Map attributes = tenant ? [tenant: tenant] : [:]
        return [getRoles: { [Roles.INTERNAL] }, getAttributes: { attributes }] as Authentication
    }

    private static UserController controllerThatChangesPasswords(Closure<Boolean> behavior) {
        UserController controller = new UserController()
        controller.tenantAwareUserService = new TenantAwareUserService() {
            @Override
            boolean changePassword(ChangePasswordRequest changePasswordRequest) {
                return behavior.call(changePasswordRequest)
            }
        }
        return controller
    }

    private static UserController controllerThatRegisters(List<List> calls) {
        UserController controller = new UserController()
        controller.tenantAwareUserService = new TenantAwareUserService() {
            @Override
            User registerUser(RegistrationRequest request, Authentication authentication) {
                calls << [request, authentication]
                return new User(username: request.username)
            }
        }
        return controller
    }
}
