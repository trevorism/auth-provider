package com.trevorism.auth.controller

import com.trevorism.auth.errors.AuthException
import com.trevorism.auth.errors.CredentialStoreException
import com.trevorism.auth.model.*
import com.trevorism.auth.service.PlatformAccounts
import com.trevorism.auth.service.TenantAwareUserService
import com.trevorism.auth.service.UserService
import com.trevorism.secure.Permissions
import com.trevorism.secure.Roles
import com.trevorism.secure.Secure
import io.micronaut.core.annotation.Nullable
import io.micronaut.http.HttpStatus
import io.micronaut.http.MediaType
import io.micronaut.http.annotation.*
import io.micronaut.http.exceptions.HttpStatusException
import io.micronaut.security.authentication.Authentication
import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag
import jakarta.inject.Inject

@Controller("/user")
class UserController {

    @Inject
    private UserService passThruUserService

    @Inject
    private TenantAwareUserService tenantAwareUserService

    @Tag(name = "User Operations")
    @Operation(summary = "Returns the list of all users **Secure")
    @Get(value = "/", produces = MediaType.APPLICATION_JSON)
    @Secure(Roles.TENANT_ADMIN)
    List<User> listUsers(Authentication authentication) {
        PlatformAccounts.refuseAppCallers(authentication)
        passThruUserService.listUsers()
    }

    @Tag(name = "User Operations")
    @Operation(summary = "Get a user by id **Secure")
    @Get(value = "/{id}", produces = MediaType.APPLICATION_JSON)
    @Secure(value = Roles.USER, permissions = Permissions.READ)
    User getUser(long id, Authentication authentication) {
        PlatformAccounts.refuseAppCallers(authentication)
        String userId = String.valueOf(id)
        if (Roles.USER in authentication.roles && authentication.attributes.get("id") != userId) {
            throw new AuthException("Users may only read their own account")
        }
        passThruUserService.getUser(userId)
    }

    @Tag(name = "User Operations")
    @Operation(summary = "Delete a user by id **Secure")
    @Delete(value = "/{username}", produces = MediaType.APPLICATION_JSON)
    @Secure(Roles.TENANT_ADMIN)
    User removeUser(String username, Authentication authentication) {
        PlatformAccounts.requireAdministrator(authentication, authentication.attributes.get("tenant") as String)
        User user = passThruUserService.getIdentity(username) as User
        if (!user) {
            throw new HttpStatusException(HttpStatus.NOT_FOUND, "No user named ${username}")
        }
        passThruUserService.deleteUser(user.id)
    }

    @Tag(name = "User Operations")
    @Operation(summary = "Register a user with username, password, and email")
    @Post(value = "/", produces = MediaType.APPLICATION_JSON, consumes = MediaType.APPLICATION_JSON)
    User registerUser(@Body RegistrationRequest user, @Nullable Authentication authentication) {
        tenantAwareUserService.registerUser(user, authentication)
    }

    @Tag(name = "User Operations")
    @Operation(summary = "Reset Password **Secure")
    @Post(value = "/reset", produces = MediaType.APPLICATION_JSON, consumes = MediaType.APPLICATION_JSON)
    @Secure(value = Roles.SYSTEM, allowInternal = true, allowTenant = true)
    boolean resetPassword(@Body ForgotPasswordRequest forgotPasswordRequest, Authentication authentication) {
        String callerTenant = authentication.getAttributes().get("tenant")
        if (callerTenant && callerTenant != forgotPasswordRequest.tenantGuid) {
            throw new AuthException("Unable to reset a password in another tenant")
        }
        try {
            tenantAwareUserService.forgotPassword(forgotPasswordRequest)
        } catch (CredentialStoreException e) {
            throw e
        } catch (Exception ignored) {
            return false
        }
        return true
    }

    @Tag(name = "User Operations")
    @Operation(summary = "Change Password")
    @Post(value = "/change", produces = MediaType.APPLICATION_JSON, consumes = MediaType.APPLICATION_JSON)
    boolean changePassword(@Body ChangePasswordRequest changePasswordRequest) {
        try {
            return tenantAwareUserService.changePassword(changePasswordRequest)
        } catch (CredentialStoreException e) {
            throw e
        } catch (Exception ignored) {
            return false
        }
    }

    @Tag(name = "User Operations")
    @Operation(summary = "Get the current user **Secure")
    @Get(value = "/me", produces = MediaType.APPLICATION_JSON)
    @Secure(value = Roles.USER, permissions = Permissions.READ)
    User getCurrentUser(Authentication authentication) {
        User user = tenantAwareUserService.getCurrentUser(authentication)
        if (!user) {
            throw new HttpStatusException(HttpStatus.NOT_FOUND, "No user account for this identity")
        }
        return user
    }

    @Tag(name = "User Operations")
    @Operation(summary = "Activate a user by username **Secure")
    @Post(value = "/activate", produces = MediaType.APPLICATION_JSON, consumes = MediaType.APPLICATION_JSON)
    @Secure(Roles.TENANT_ADMIN)
    boolean activateUser(@Body ActivationRequest activationRequest, Authentication authentication) {
        tenantAwareUserService.activateUser(activationRequest, authentication)
    }

    @Tag(name = "User Operations")
    @Operation(summary = "Deactivate a user by username **Secure")
    @Post(value = "/deactivate", produces = MediaType.APPLICATION_JSON, consumes = MediaType.APPLICATION_JSON)
    @Secure(Roles.TENANT_ADMIN)
    boolean deactivateUser(@Body ActivationRequest activationRequest, Authentication authentication) {
        tenantAwareUserService.deactivateUser(activationRequest, authentication)
    }

    @Tag(name = "User Operations")
    @Operation(summary = "Update the permissions of a user by username **Secure")
    @Post(value = "/permissions", produces = MediaType.APPLICATION_JSON, consumes = MediaType.APPLICATION_JSON)
    @Secure(Roles.TENANT_ADMIN)
    User updatePermissions(@Body PermissionsRequest permissionsRequest, Authentication authentication) {
        tenantAwareUserService.updatePermissions(permissionsRequest, authentication)
    }

}
