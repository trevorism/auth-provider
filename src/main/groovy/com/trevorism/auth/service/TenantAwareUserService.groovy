package com.trevorism.auth.service

import com.trevorism.auth.bean.TenantTokenSecureHttpClientProvider
import com.trevorism.auth.errors.AuthException
import com.trevorism.auth.errors.CredentialStoreException
import com.trevorism.auth.model.*
import com.trevorism.data.FastDatastoreRepository
import com.trevorism.data.Repository
import com.trevorism.data.exception.DataOperationException
import com.trevorism.data.model.filtering.FilterConstants
import com.trevorism.data.model.filtering.SimpleFilter
import com.trevorism.http.util.InvalidRequestException
import com.trevorism.secure.Permissions
import com.trevorism.secure.Roles
import io.micronaut.security.authentication.Authentication
import jakarta.inject.Inject
import org.slf4j.Logger
import org.slf4j.LoggerFactory

import java.time.Instant
import java.time.temporal.ChronoUnit

@jakarta.inject.Singleton
class TenantAwareUserService implements TenantUserService {

    private static final Logger log = LoggerFactory.getLogger(TenantAwareUserService)
    private static final int NOT_FOUND = 404

    private static final List<String> SUPPORTED_PERMISSIONS = [Permissions.CREATE, Permissions.READ,
                                                               Permissions.UPDATE, Permissions.DELETE,
                                                               Permissions.EXECUTE]

    @Inject
    private Emailer emailer

    @Inject
    TenantTokenSecureHttpClientProvider generateTokenSecureHttpClientProvider

    @Inject
    ProvisioningConfiguration provisioningConfiguration

    @Override
    User registerUser(RegistrationRequest request, Authentication authentication) {
        if (request?.tenantGuid && !tenantExists(request.tenantGuid)) {
            log.warn("Registration named an unknown tenant: ${request.tenantGuid}")
            throw new AuthException("Unable to register user")
        }
        Repository<User> repository = createUserRepository(request.tenantGuid)
        validateRegistration(repository, request)

        User user = createDefaultUserFromRegistrationRequest(request, callerAdministersTenant(authentication, request.tenantGuid))
        User createdUser = repository.create(user)

        if (!request.doNotNotifySiteAdminOfRegistration) {
            emailer.sendRegistrationEmailToNotifySiteAdmin(user.username, user.email, user.tenantGuid)
        }
        return cleanUser(createdUser)
    }

    @Override
    User forgotPassword(ForgotPasswordRequest forgotPasswordRequest) {
        Repository<User> repository = createUserRepository(forgotPasswordRequest.tenantGuid)

        User user = getUserByUsername(repository, forgotPasswordRequest.username)
        if (!user) {
            throw new AuthException("Unable to locate user: ${forgotPasswordRequest.username}")
        }
        String newPassword = HashUtils.generateRawSecret()
        user.password = newPassword
        user = setPasswordAndSalt(user)
        user.credentialsChangedAt = new Date()
        user.dateExpired = Date.from(Instant.now().plus(1, ChronoUnit.DAYS))
        User updatedUser = repository.update(user.id, user)

        emailer.sendForgotPasswordEmail(user.email, user.username, newPassword, forgotPasswordRequest.tenantGuid)
        return cleanUser(updatedUser)
    }

    @Override
    boolean activateUser(ActivationRequest activationRequest, Authentication authentication) {
        validateActivationRequest(authentication, activationRequest)
        Repository<User> repository = createUserRepository(activationRequest.tenantGuid)
        User toUpdate = getUserByUsername(repository, activationRequest.getUsername())

        toUpdate.active = true
        toUpdate.admin = activationRequest.isAdmin
        toUpdate.dateExpired = Date.from(Instant.now().plus(365, ChronoUnit.DAYS))
        def result = repository.update(toUpdate.id, toUpdate)
        if (result) {
            if (!activationRequest.doNotSendWelcomeEmail) {
                emailer.sendActivationEmail(toUpdate.email, activationRequest.tenantGuid)
            }
            return true
        }
        return false
    }

    @Override
    boolean deactivateUser(ActivationRequest activationRequest, Authentication authentication) {
        validateActivationRequest(authentication, activationRequest)
        Repository<User> repository = createUserRepository(activationRequest.tenantGuid)
        User toUpdate = getUserByUsername(repository, activationRequest.getUsername())
        toUpdate.active = false
        return repository.update(toUpdate.id, toUpdate)
    }

    @Override
    Identity authenticate(TokenRequest tokenRequest) {
        String username = tokenRequest?.id
        String password = tokenRequest?.password

        if (!username || !password) {
            return null
        }

        Repository<User> repository = createUserRepository(tokenRequest.tenantGuid)
        User user = getUserByUsername(repository, username)

        if (!user || !user.username || !user.password || !user.salt || !user.active || HashUtils.isExpired(user.dateExpired)) {
            return null
        }

        if (!validatePasswordsMatch(user, password)) {
            return null
        }
        upgradeLegacyHash(repository, user, password)
        return user
    }

    private static void upgradeLegacyHash(Repository<User> repository, User user, String password) {
        if (!HashUtils.needsRehash(new SaltedPassword(user.salt, user.password))) {
            return
        }
        try {
            user.password = password
            repository.update(user.id, setPasswordAndSalt(user))
        } catch (Exception e) {
            log.error("Unable to upgrade the password hash for user ${user.id}: ${e.message}")
        }
    }

    @Override
    User getCurrentUser(Authentication authentication) {
        String id = authentication.getAttributes().get("id")
        String tenant = authentication.getAttributes().get("tenant")
        Repository<User> repository = createUserRepository(tenant)
        try {
            return cleanUser(repository.get(id))
        } catch (DataOperationException e) {
            if (isNotFound(e)) {
                return null
            }
            throw e
        }
    }

    private static boolean isNotFound(DataOperationException e) {
        Throwable cause = e.cause
        return cause instanceof InvalidRequestException && cause.statusCode == NOT_FOUND
    }

    @Override
    boolean changePassword(ChangePasswordRequest changePasswordRequest) {
        Repository<User> repository = createUserRepository(changePasswordRequest.tenantGuid)
        User user = getUserByUsername(repository, changePasswordRequest.username)

        if (!validatePasswordsMatch(user, changePasswordRequest.currentPassword)) {
            return false
        }
        user.password = changePasswordRequest.desiredPassword
        user = setPasswordAndSalt(user)
        user.credentialsChangedAt = new Date()
        user.dateExpired = Date.from(Instant.now().plus(365, ChronoUnit.DAYS))

        User updatedUser = repository.update(user.id, user)
        return updatedUser
    }

    @Override
    User updatePermissions(PermissionsRequest permissionsRequest, Authentication authentication) {
        validatePermissionsRequest(authentication, permissionsRequest)
        Repository<User> repository = createUserRepository(permissionsRequest.tenantGuid)
        User toUpdate = getUserByUsername(repository, permissionsRequest.username)
        if (!toUpdate) {
            throw new AuthException("Unable to locate user: ${permissionsRequest.username}")
        }

        toUpdate.permissions = normalizePermissions(permissionsRequest.permissions)
        return cleanUser(repository.update(toUpdate.id, toUpdate))
    }

    protected Repository<Tenant> createTenantRepository() {
        return new FastDatastoreRepository<>(Tenant, generateTokenSecureHttpClientProvider.getSecureHttpClient(null))
    }

    private boolean tenantExists(String tenantGuid) {
        try {
            return createTenantRepository()
                    .filter(new SimpleFilter("guid", FilterConstants.OPERATOR_EQUAL, tenantGuid))
                    .any { it.guid == tenantGuid }
        } catch (Exception e) {
            log.error("Unable to look up tenant ${tenantGuid}: ${e.message}")
            return false
        }
    }

    private static boolean callerAdministersTenant(Authentication authentication, String tenantGuid) {
        if (!authentication?.roles) {
            return false
        }
        String role = authentication.roles.first().toString()
        String callerTenant = authentication.attributes.get("tenant")
        if (role == Roles.TENANT_ADMIN) {
            return callerTenant == tenantGuid
        }
        return role in [Roles.ADMIN, Roles.SYSTEM] && (!callerTenant || callerTenant == tenantGuid)
    }

    protected Repository<User> createUserRepository(String tenantGuid) {
        return new FastDatastoreRepository<>(User, generateTokenSecureHttpClientProvider.getSecureHttpClient(tenantGuid))
    }

    private static void validatePermissionsRequest(Authentication authentication, PermissionsRequest permissionsRequest) {
        if (!permissionsRequest?.username) {
            throw new AuthException("A username is required")
        }
        String tenant = authentication.getAttributes().get("tenant")
        if (tenant && tenant != permissionsRequest.tenantGuid) {
            throw new AuthException("Tenant Admins may only update permissions for their tenant")
        }
        PlatformAccounts.requireAdministrator(authentication, permissionsRequest.tenantGuid)
    }

    private static String normalizePermissions(String permissions) {
        String requested = permissions?.toUpperCase() ?: ""
        return SUPPORTED_PERMISSIONS.findAll { requested.contains(it) }.join("")
    }

    @Override
    Identity getIdentity(TokenRequest tokenRequest) {
        Repository<User> repository = createUserRepository(tokenRequest.tenantGuid)
        return getUserByUsername(repository, tokenRequest.id)
    }

    @Override
    Identity getIdentityByEmail(String tenantGuid, String email) {
        try {
            List<User> matches = createUserRepository(tenantGuid).filter(new SimpleFilter("email", FilterConstants.OPERATOR_EQUAL, email.toLowerCase()))
            return matches?.size() == 1 ? matches[0] : null
        } catch (Exception e) {
            log.error("Unable to look up a user by email in tenant ${tenantGuid}: ${e.message}")
            throw new CredentialStoreException("Unable to read user credentials", e)
        }
    }

    private void validateActivationRequest(Authentication authentication, ActivationRequest activationRequest) {
        String role = authentication.getRoles().first().toString()
        if (activationRequest.isAdmin && !isAuthorizedToGrantAdmin(authentication, role, activationRequest.tenantGuid)) {
            throw new AuthException("User is not authorized to activate an admin user")
        }
        String tenant = authentication.getAttributes().get("tenant")
        if (tenant && tenant != activationRequest.tenantGuid) {
            throw new AuthException("Tenant Admins may only activate users for their tenant")
        }
        PlatformAccounts.requireAdministrator(authentication, activationRequest.tenantGuid)
    }

    private boolean isAuthorizedToGrantAdmin(Authentication authentication, String role, String tenantGuid) {
        if (role == Roles.ADMIN) {
            return true
        }
        if (role != Roles.SYSTEM || !tenantGuid) {
            return false
        }
        if (!provisioningConfiguration.tenantAdminGrantors.contains(authentication.name)) {
            log.warn("Refused a tenant admin grant in ${tenantGuid} to app ${authentication.name}: it does not provision tenants")
            return false
        }
        return true
    }

    private static boolean validatePasswordsMatch(User user, String password) {
        SaltedPassword sp = new SaltedPassword(user.salt, user.password)
        return HashUtils.validatePasswordsMatch(sp, password)
    }

    private static User createDefaultUserFromRegistrationRequest(RegistrationRequest request, boolean callerAdministersTenant) {
        User user = request.toUser()

        if (!request.tenantGuid) {
            setUserRegistrationDefaultsForDefaultTenant(user)
        } else if (!callerAdministersTenant) {
            user.active = false
            user.permissions = null
        }

        user.dateCreated = new Date()
        if (user.isActive()) {
            user.dateExpired = Date.from(Instant.now().plus(365, ChronoUnit.DAYS))
        }

        user.username = user.username.toLowerCase()
        user.email = user.email.toLowerCase()
        return setPasswordAndSalt(user)
    }

    private static void setUserRegistrationDefaultsForDefaultTenant(User user) {
        user.active = false
        user.permissions = "${Permissions.CREATE}${Permissions.READ}${Permissions.EXECUTE}"
    }

    private static User setPasswordAndSalt(User user) {
        SaltedPassword sp = HashUtils.createPasswordAndSalt(user.password)
        user.salt = sp.salt
        user.password = sp.password
        return user
    }

    private static boolean userMatchesCurrentUsers(Repository<User> repository, RegistrationRequest request) {
        List<User> allUsers = repository.list()
        return allUsers.any { it.username.toLowerCase() == request.username.toLowerCase() || it.email.toLowerCase() == request.email.toLowerCase() }
    }

    private static User cleanUser(User user) {
        user?.password = null
        user?.salt = null
        return user
    }

    private static User getUserByUsername(Repository<User> repository, String username) {
        try {
            return repository.filter(new SimpleFilter("username", FilterConstants.OPERATOR_EQUAL, username.toLowerCase()))[0]
        } catch (Exception e) {
            log.error("Unable to retrieve user credentials from database for user: ${username} with message: ${e.message}")
            throw new CredentialStoreException("Unable to read user credentials", e)
        }
    }

    private static boolean validateRegistration(Repository<User> repository, RegistrationRequest request) {
        if (!request || !request.username || !request.password || !request.email) {
            log.warn("Registration missing a required field")
            throw new AuthException("Unable to register user")
        }
        if (request.username.length() < 3 || request.password.length() < 6) {
            log.warn("Registration username/password length not acceptable")
            throw new AuthException("Unable to register user")
        }
        if (!request.email.contains("@")) {
            log.warn("Email is not formatted correctly")
            throw new AuthException("Unable to register user")
        }
        if (request.email.count(".") > 4) {
            log.warn("Email has too many periods")
            throw new AuthException("Unable to register user")
        }
        if (userMatchesCurrentUsers(repository, request)) {
            log.warn("Registration detected duplicate username or email")
            throw new AuthException("Unable to register user. Duplicate detected.")
        }
        return true
    }
}
