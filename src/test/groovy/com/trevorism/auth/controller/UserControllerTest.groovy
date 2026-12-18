package com.trevorism.auth.controller

import com.trevorism.auth.model.ChangePasswordRequest
import com.trevorism.auth.model.RegistrationRequest
import com.trevorism.auth.model.User
import com.trevorism.auth.service.TenantAwareUserService
import com.trevorism.secure.Roles
import io.micronaut.security.authentication.Authentication
import org.junit.jupiter.api.Test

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
