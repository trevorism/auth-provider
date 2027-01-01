package com.trevorism.auth.service

import com.trevorism.EmailClient
import com.trevorism.auth.bean.TenantTokenSecureHttpClientProvider
import com.trevorism.auth.errors.AuthException
import com.trevorism.auth.errors.CredentialStoreException
import com.trevorism.auth.model.ActivationRequest
import com.trevorism.auth.model.ChangePasswordRequest
import com.trevorism.auth.model.ForgotPasswordRequest
import com.trevorism.auth.model.PermissionsRequest
import com.trevorism.auth.model.RegistrationRequest
import com.trevorism.auth.model.SaltedPassword
import com.trevorism.auth.model.Tenant
import com.trevorism.auth.model.TokenRequest
import com.trevorism.auth.model.User
import com.trevorism.data.Repository
import com.trevorism.data.exception.DataOperationException
import com.trevorism.data.model.filtering.SimpleFilter
import com.trevorism.http.util.InvalidRequestException
import com.trevorism.https.SecureHttpClient
import com.trevorism.secure.Permissions
import com.trevorism.secure.Roles
import io.micronaut.security.authentication.Authentication
import org.junit.jupiter.api.Test

import java.lang.reflect.Field
import java.time.Instant
import java.time.temporal.ChronoUnit

import static org.junit.jupiter.api.Assertions.assertThrows

class TenantAwareUserServiceTest {

    @Test
    void testGetIdentityByEmailFindsTheSingleMatchInTheTenant() {
        Map factoryArgs = [:]
        User alice = new User(username: "alice", email: "alice@trevorism.com")
        def service = buildServiceWith(repositoryOf([alice, new User(username: "bob", email: "bob@trevorism.com")]), new RecordingEmailer(), factoryArgs)

        assert service.getIdentityByEmail("t1", "Alice@Trevorism.com").is(alice)
        assert factoryArgs.tenantGuid == "t1"
    }

    @Test
    void testGetIdentityByEmailWithoutMatchReturnsNull() {
        def service = buildServiceWith(repositoryOf([new User(username: "bob", email: "bob@trevorism.com")]))
        assert !service.getIdentityByEmail("t1", "alice@trevorism.com")
    }

    @Test
    void testGetIdentityByEmailSurfacesAnUnreadableCredentialStore() {
        def service = buildServiceWith(
                [filter: { SimpleFilter f -> throw new IllegalStateException("datastore down") }] as Repository<User>)

        assertThrows(CredentialStoreException) { service.getIdentityByEmail("t1", "alice@trevorism.com") }
    }

    @Test
    void testGetIdentityByEmailSharedByTwoAccountsReturnsNull() {
        def service = buildServiceWith(repositoryOf([new User(username: "alice", email: "alice@trevorism.com"),
                                                     new User(username: "alice2", email: "alice@trevorism.com")]))
        assert !service.getIdentityByEmail("t1", "alice@trevorism.com")
    }

    @Test
    void testValidateCredentialsNullRequest() {
        assert !buildService().authenticate(null)
    }

    @Test
    void testValidateCredentialsMissingUsername() {
        assert !buildService().authenticate(new TokenRequest(id: null, password: "secret"))
    }

    @Test
    void testValidateCredentialsMissingPassword() {
        assert !buildService().authenticate(new TokenRequest(id: "user", password: ""))
    }

    @Test
    void testRegisterUserMissingUsername() {
        def request = new RegistrationRequest(username: null, password: "secret1", email: "a@trevorism.com")
        assertThrows(AuthException) { buildService().registerUser(request, null) }
    }

    @Test
    void testRegisterUserShortUsername() {
        def request = new RegistrationRequest(username: "ab", password: "secret1", email: "a@trevorism.com")
        assertThrows(AuthException) { buildService().registerUser(request, null) }
    }

    @Test
    void testRegisterUserShortPassword() {
        def request = new RegistrationRequest(username: "alice", password: "short", email: "a@trevorism.com")
        assertThrows(AuthException) { buildService().registerUser(request, null) }
    }

    @Test
    void testRegisterUserInvalidEmail() {
        def request = new RegistrationRequest(username: "alice", password: "secret1", email: "not-an-email")
        assertThrows(AuthException) { buildService().registerUser(request, null) }
    }

    @Test
    void testActivateUserNonAdminCannotActivateAdmin() {
        def request = new ActivationRequest(username: "alice", tenantGuid: "t1", isAdmin: true)
        assertThrows(AuthException) {
            buildService().activateUser(request, auth([Roles.USER], [:]))
        }
    }

    @Test
    void testActivateUserTenantAdminCannotGrantAdmin() {
        def request = new ActivationRequest(username: "alice", tenantGuid: "t1", isAdmin: true)
        assertThrows(AuthException) {
            buildService().activateUser(request, auth([Roles.TENANT_ADMIN], [tenant: "t1"]))
        }
    }

    @Test
    void testActivateUserProvisioningAppCanGrantTenantAdmin() {
        Map persisted = [:]
        def service = buildServiceWith(repositoryOf([userWithPassword("alice", "secret1", [active: false])], persisted))
        service.provisioningConfiguration = new ProvisioningConfiguration(tenantAdminGrantors: ["tenant-service"])

        assert service.activateUser(new ActivationRequest(username: "alice", tenantGuid: "t1", isAdmin: true),
                auth([Roles.SYSTEM], [:], "tenant-service"))

        assert persisted.updated.active
        assert persisted.updated.admin
    }

    @Test
    void testActivateUserOtherAppCannotGrantTenantAdmin() {
        Map persisted = [:]
        def service = buildServiceWith(repositoryOf([userWithPassword("alice", "secret1", [active: false])], persisted))
        service.provisioningConfiguration = new ProvisioningConfiguration(tenantAdminGrantors: ["tenant-service"])

        assertThrows(AuthException) {
            service.activateUser(new ActivationRequest(username: "alice", tenantGuid: "t1", isAdmin: true),
                    auth([Roles.SYSTEM], [:], "some-other-app"))
        }
        assert !persisted.updated
    }

    @Test
    void testActivateUserOtherAppStillActivatesWithoutAdmin() {
        Map persisted = [:]
        def service = buildServiceWith(repositoryOf([userWithPassword("alice", "secret1", [active: false])], persisted))
        service.provisioningConfiguration = new ProvisioningConfiguration(tenantAdminGrantors: ["tenant-service"])

        assert service.activateUser(new ActivationRequest(username: "alice", tenantGuid: "t1"),
                auth([Roles.SYSTEM], [:], "some-other-app"))

        assert persisted.updated.active
        assert !persisted.updated.admin
    }

    @Test
    void testActivateUserSystemCannotGrantGlobalAdmin() {
        def request = new ActivationRequest(username: "alice", isAdmin: true)
        assertThrows(AuthException) {
            buildService().activateUser(request, auth([Roles.SYSTEM], [:]))
        }
    }

    @Test
    void testActivateUserTenantAdminCannotCrossTenant() {
        def request = new ActivationRequest(username: "alice", tenantGuid: "tenantB", isAdmin: false)
        assertThrows(AuthException) {
            buildService().activateUser(request, auth([Roles.ADMIN], [tenant: "tenantA"]))
        }
    }

    @Test
    void testDeactivateUserNonAdminCannotTargetAdmin() {
        def request = new ActivationRequest(username: "alice", tenantGuid: "t1", isAdmin: true)
        assertThrows(AuthException) {
            buildService().deactivateUser(request, auth([Roles.USER], [:]))
        }
    }

    @Test
    void testASystemCallerCannotDemoteAPlatformAccount() {
        Map persisted = [:]
        def service = buildServiceWith(repositoryOf([userWithPassword("alice", "secret1", [admin: true])], persisted))

        assertThrows(AuthException) {
            service.activateUser(new ActivationRequest(username: "alice", isAdmin: false), auth([Roles.SYSTEM], [:]))
        }
        assert !persisted.updated
    }

    @Test
    void testASystemCallerCannotDeactivateAPlatformAccount() {
        Map persisted = [:]
        def service = buildServiceWith(repositoryOf([userWithPassword("alice", "secret1")], persisted))

        assertThrows(AuthException) {
            service.deactivateUser(new ActivationRequest(username: "alice"), auth([Roles.SYSTEM], [:]))
        }
        assert !persisted.updated
    }

    @Test
    void testASystemCallerCannotChangeThePermissionsOfAPlatformAccount() {
        List<User> updates = []
        def service = buildServiceOver(new User(id: "1", username: "alice", permissions: "R")) { User user -> updates << user }

        assertThrows(AuthException) {
            service.updatePermissions(new PermissionsRequest(username: "alice", permissions: "CRUDE"),
                    auth([Roles.SYSTEM], [:]))
        }
        assert updates.isEmpty()
    }

    @Test
    void testAPlatformAdministratorDemotesAndDeactivatesAPlatformAccount() {
        Map persisted = [:]
        def service = buildServiceWith(repositoryOf([userWithPassword("alice", "secret1", [admin: true])], persisted))

        assert service.activateUser(new ActivationRequest(username: "alice", isAdmin: false), auth([Roles.ADMIN], [:]))
        assert !persisted.updated.admin

        assert service.deactivateUser(new ActivationRequest(username: "alice"), auth([Roles.ADMIN], [:]))
        assert !persisted.updated.active
    }

    @Test
    void testAPlatformAdministratorChangesThePermissionsOfAPlatformAccount() {
        def service = buildServiceOver(new User(id: "1", username: "alice", permissions: "R"))

        User result = service.updatePermissions(new PermissionsRequest(username: "alice", permissions: "CR"),
                auth([Roles.ADMIN], [:]))

        assert result.permissions == "CR"
    }

    @Test
    void testASystemCallerStillDeactivatesAccountsInsideATenant() {
        Map persisted = [:]
        def service = buildServiceWith(repositoryOf([userWithPassword("alice", "secret1")], persisted))

        assert service.deactivateUser(new ActivationRequest(username: "alice", tenantGuid: "t1"), auth([Roles.SYSTEM], [:]))
        assert !persisted.updated.active
    }

    @Test
    void testUpdatePermissionsNormalizesToCanonicalOrder() {
        User stored = new User(id: "1", username: "alice", permissions: "R")
        def service = buildServiceOver(stored)

        User result = service.updatePermissions(
                new PermissionsRequest(username: "alice", tenantGuid: "t1", permissions: "edcrucr"),
                auth([Roles.TENANT_ADMIN], [tenant: "t1"]))

        assert result.permissions == "CRUDE"
    }

    @Test
    void testUpdatePermissionsDropsUnsupportedCharacters() {
        User stored = new User(id: "1", username: "alice", permissions: "CRUDE")
        def service = buildServiceOver(stored)

        User result = service.updatePermissions(
                new PermissionsRequest(username: "alice", tenantGuid: "t1", permissions: "R;X X'"),
                auth([Roles.TENANT_ADMIN], [tenant: "t1"]))

        assert result.permissions == "R"
    }

    @Test
    void testUpdatePermissionsClearsWhenNoneRequested() {
        User stored = new User(id: "1", username: "alice", permissions: "CRUDE")
        def service = buildServiceOver(stored)

        User result = service.updatePermissions(
                new PermissionsRequest(username: "alice", tenantGuid: "t1", permissions: null),
                auth([Roles.TENANT_ADMIN], [tenant: "t1"]))

        assert result.permissions == ""
    }

    @Test
    void testUpdatePermissionsPreservesThePasswordAndSaltThatArePersisted() {
        User stored = new User(id: "1", username: "alice", permissions: "R", password: "hashed", salt: "s4lt")
        Map persisted = [:]
        def service = buildServiceOver(stored) { User user ->
            persisted = [password: user.password, salt: user.salt, permissions: user.permissions]
        }

        service.updatePermissions(
                new PermissionsRequest(username: "alice", tenantGuid: "t1", permissions: "CR"),
                auth([Roles.TENANT_ADMIN], [tenant: "t1"]))

        assert persisted.password == "hashed"
        assert persisted.salt == "s4lt"
        assert persisted.permissions == "CR"
    }

    @Test
    void testUpdatePermissionsReturnsACleanedUser() {
        User stored = new User(id: "1", username: "alice", password: "hashed", salt: "s4lt")
        def service = buildServiceOver(stored)

        User result = service.updatePermissions(
                new PermissionsRequest(username: "alice", tenantGuid: "t1", permissions: "R"),
                auth([Roles.TENANT_ADMIN], [tenant: "t1"]))

        assert !result.password
        assert !result.salt
    }

    @Test
    void testUpdatePermissionsTenantAdminCannotCrossTenant() {
        def service = buildServiceOver(new User(id: "1", username: "alice"))
        def request = new PermissionsRequest(username: "alice", tenantGuid: "tenantB", permissions: "R")

        assertThrows(AuthException) {
            service.updatePermissions(request, auth([Roles.TENANT_ADMIN], [tenant: "tenantA"]))
        }
    }

    @Test
    void testUpdatePermissionsGlobalAdminMayTargetAnyTenant() {
        User stored = new User(id: "1", username: "alice", permissions: "R")
        def service = buildServiceOver(stored)

        User result = service.updatePermissions(
                new PermissionsRequest(username: "alice", tenantGuid: "anyTenant", permissions: "CR"),
                auth([Roles.ADMIN], [:]))

        assert result.permissions == "CR"
    }

    @Test
    void testUpdatePermissionsRequiresAUsername() {
        def service = buildServiceOver(new User(id: "1", username: "alice"))

        assertThrows(AuthException) {
            service.updatePermissions(new PermissionsRequest(tenantGuid: "t1", permissions: "R"),
                    auth([Roles.ADMIN], [:]))
        }
    }

    @Test
    void testUpdatePermissionsThrowsWhenTheUserIsMissing() {
        def service = buildServiceOver(null)

        assertThrows(AuthException) {
            service.updatePermissions(new PermissionsRequest(username: "ghost", tenantGuid: "t1", permissions: "R"),
                    auth([Roles.ADMIN], [:]))
        }
    }

    @Test
    void testRegisterUserHashesThePasswordAndLowercasesIdentifiers() {
        Map persisted = [:]
        def service = buildServiceWith(repositoryOf([], persisted))

        User result = service.registerUser(new RegistrationRequest(username: "Alice", password: "secret1",
                email: "Alice@Trevorism.com", tenantGuid: "t1"), null)

        assert persisted.created.username == "alice"
        assert persisted.created.email == "alice@trevorism.com"
        assert persisted.created.password != "secret1"
        assert HashUtils.validatePasswordsMatch(
                new SaltedPassword(persisted.created.salt, persisted.created.password), "secret1")
        assert persisted.created.dateCreated
        assert !result.password
        assert !result.salt
    }

    @Test
    void testRegisterUserOnTheDefaultTenantIsInactiveWithBaselinePermissions() {
        Map persisted = [:]
        def service = buildServiceWith(repositoryOf([], persisted))

        service.registerUser(new RegistrationRequest(username: "alice", password: "secret1",
                email: "alice@trevorism.com", autoRegister: true), auth([Roles.ADMIN], [:]))

        assert !persisted.created.active
        assert persisted.created.permissions == "${Permissions.CREATE}${Permissions.READ}${Permissions.EXECUTE}"
        assert !persisted.created.dateExpired
    }

    @Test
    void testATenantRegistrationFromASystemCallerHonorsAutoRegisterAndPermissions() {
        Map created = registerInTenantT1As(auth([Roles.SYSTEM], [:]))

        assert created.active
        assert created.permissions == "R"
        assert created.dateExpired.after(new Date())
    }

    @Test
    void testATenantRegistrationFromAnAdminHonorsAutoRegisterAndPermissions() {
        Map created = registerInTenantT1As(auth([Roles.ADMIN], [:]))

        assert created.active
        assert created.permissions == "R"
    }

    @Test
    void testATenantAdminCanActivateRegistrationsInTheirOwnTenant() {
        Map created = registerInTenantT1As(auth([Roles.TENANT_ADMIN], [tenant: "t1"]))

        assert created.active
        assert created.permissions == "R"
    }

    @Test
    void testAnAnonymousTenantRegistrationIsInactiveWithoutTheRequestedPermissions() {
        assertDowngraded(registerInTenantT1As(null))
    }

    @Test
    void testAUserTokenCannotActivateATenantRegistration() {
        assertDowngraded(registerInTenantT1As(auth([Roles.USER], [tenant: "t1"])))
    }

    @Test
    void testATenantAdminCannotActivateRegistrationsInAnotherTenant() {
        assertDowngraded(registerInTenantT1As(auth([Roles.TENANT_ADMIN], [tenant: "t2"])))
    }

    @Test
    void testASystemCallerBoundToAnotherTenantCannotActivateRegistrations() {
        assertDowngraded(registerInTenantT1As(auth([Roles.SYSTEM], [tenant: "t2"])))
    }

    @Test
    void testAnInternalTokenCannotActivateATenantRegistration() {
        assertDowngraded(registerInTenantT1As(auth([Roles.INTERNAL], [:])))
    }

    @Test
    void testARegistrationNamingAnUnknownTenantIsRefusedBeforeAnythingIsStored() {
        Map persisted = [:]
        def service = buildServiceWith(repositoryOf([], persisted))
        def request = new RegistrationRequest(username: "alice", password: "secret1", email: "alice@trevorism.com",
                tenantGuid: "missing", autoRegister: true)

        assertThrows(AuthException) { service.registerUser(request, auth([Roles.ADMIN], [:])) }
        assert !persisted.created
    }

    @Test
    void testARegistrationIsRefusedWhenTheTenantLookupFails() {
        Map persisted = [:]
        def service = buildServiceWith(repositoryOf([], persisted), new RecordingEmailer(), [:],
                [filter: { SimpleFilter f -> throw new IllegalStateException("datastore down") }] as Repository<Tenant>)
        def request = new RegistrationRequest(username: "alice", password: "secret1", email: "alice@trevorism.com",
                tenantGuid: "t1")

        assertThrows(AuthException) { service.registerUser(request, null) }
        assert !persisted.created
    }

    @Test
    void testTheTenantLookupMatchesOnTheGuid() {
        List<SimpleFilter> lookups = []
        def service = buildServiceWith(repositoryOf([]), new RecordingEmailer(), [:], tenantsOf(["t1"], lookups))

        service.registerUser(new RegistrationRequest(username: "alice", password: "secret1",
                email: "alice@trevorism.com", tenantGuid: "t1"), null)

        assert lookups*.field == ["guid"]
        assert lookups*.value == ["t1"]
    }

    private static Map registerInTenantT1As(Authentication caller) {
        Map persisted = [:]
        def service = buildServiceWith(repositoryOf([], persisted))
        service.registerUser(new RegistrationRequest(username: "alice", password: "secret1",
                email: "alice@trevorism.com", tenantGuid: "t1", autoRegister: true, permissions: "R"), caller)
        return persisted.created
    }

    private static void assertDowngraded(Map created) {
        assert !created.active
        assert !created.permissions
        assert !created.dateExpired
    }

    @Test
    void testRegisterUserRejectsADuplicateUsernameRegardlessOfCase() {
        def service = buildServiceWith(repositoryOf([new User(username: "alice", email: "alice@trevorism.com")]))
        def request = new RegistrationRequest(username: "ALICE", password: "secret1", email: "other@trevorism.com")

        assertThrows(AuthException) { service.registerUser(request, null) }
    }

    @Test
    void testRegisterUserRejectsADuplicateEmail() {
        def service = buildServiceWith(repositoryOf([new User(username: "alice", email: "alice@trevorism.com")]))
        def request = new RegistrationRequest(username: "bob", password: "secret1", email: "Alice@trevorism.com")

        assertThrows(AuthException) { service.registerUser(request, null) }
    }

    @Test
    void testRegisterUserNotifiesTheSiteAdminUnlessSuppressed() {
        def emailer = new RecordingEmailer()
        def service = buildServiceWith(repositoryOf([]), emailer)

        service.registerUser(new RegistrationRequest(username: "alice", password: "secret1",
                email: "alice@trevorism.com", tenantGuid: "t1"), null)

        assert emailer.sent.size() == 1
        assert emailer.sent[0].type == "registration"
        assert emailer.sent[0].username == "alice"
        assert emailer.sent[0].tenantGuid == "t1"

        service.registerUser(new RegistrationRequest(username: "bob", password: "secret1",
                email: "bob@trevorism.com", tenantGuid: "t1", doNotNotifySiteAdminOfRegistration: true), null)

        assert emailer.sent.size() == 1
    }

    @Test
    void testForgotPasswordThrowsWhenTheUserIsMissing() {
        def service = buildServiceWith(repositoryOf([]))

        assertThrows(AuthException) {
            service.forgotPassword(new ForgotPasswordRequest(username: "ghost", tenantGuid: "t1"))
        }
    }

    @Test
    void testForgotPasswordEmailsAPasswordThatMatchesWhatIsPersisted() {
        Map persisted = [:]
        def emailer = new RecordingEmailer()
        def service = buildServiceWith(repositoryOf([userWithPassword("alice", "secret1")], persisted), emailer)

        User result = service.forgotPassword(new ForgotPasswordRequest(username: "alice", tenantGuid: "t1"))

        assert emailer.sent[0].type == "forgotPassword"
        assert emailer.sent[0].tenantGuid == "t1"
        assert HashUtils.validatePasswordsMatch(
                new SaltedPassword(persisted.updated.salt, persisted.updated.password), emailer.sent[0].password)
        assert !result.password
        assert !result.salt
    }

    @Test
    void testForgotPasswordLinksToTrevorismWhateverAudienceTheCallerSends() {
        List<String> posted = []
        Emailer emailer = new Emailer({ String tenantId -> {} as SecureHttpClient } as TenantTokenSecureHttpClientProvider)
        emailer.emailClient = new EmailClient([post: { url, body -> posted << (body as String); "{}" }] as SecureHttpClient)
        emailer.tenantRepository = [filter: { f -> [new Tenant(guid: "t1", domain: "acme.com")] }] as Repository
        def service = buildServiceWith(repositoryOf([userWithPassword("alice", "secret1")]), emailer)

        service.forgotPassword(new ForgotPasswordRequest(username: "alice", tenantGuid: "t1", audience: "trevorism.com@attacker.example"))

        assert posted[0].contains("${Emailer.CHANGE_PASSWORD_URL}/t1")
        assert !posted[0].contains("attacker.example")
    }

    @Test
    void testForgotPasswordExpiresTheTemporaryPasswordInADay() {
        Map persisted = [:]
        def service = buildServiceWith(repositoryOf([userWithPassword("alice", "secret1")], persisted))

        service.forgotPassword(new ForgotPasswordRequest(username: "alice", tenantGuid: "t1"))

        Date expiry = persisted.updated.dateExpired
        assert expiry.after(new Date())
        assert expiry.before(Date.from(Instant.now().plus(2, ChronoUnit.DAYS)))
    }

    @Test
    void testActivateUserActivatesGrantsAdminAndSetsExpiry() {
        Map persisted = [:]
        def service = buildServiceWith(repositoryOf([userWithPassword("alice", "secret1", [active: false])], persisted))

        assert service.activateUser(new ActivationRequest(username: "alice", tenantGuid: "t1", isAdmin: true),
                auth([Roles.ADMIN], [:]))

        assert persisted.updated.active
        assert persisted.updated.admin
        assert persisted.updated.dateExpired.after(new Date())
    }

    @Test
    void testActivateUserReturnsFalseWhenThePersistFails() {
        def repository = repositoryOf([userWithPassword("alice", "secret1")], [:]) { null }
        def service = buildServiceWith(repository)

        assert !service.activateUser(new ActivationRequest(username: "alice", tenantGuid: "t1"), auth([Roles.ADMIN], [:]))
    }

    @Test
    void testActivateUserSendsTheWelcomeEmailOnlyWhenRequested() {
        def emailer = new RecordingEmailer()
        def service = buildServiceWith(repositoryOf([userWithPassword("alice", "secret1")]), emailer)

        service.activateUser(new ActivationRequest(username: "alice", tenantGuid: "t1"), auth([Roles.ADMIN], [:]))
        assert emailer.sent.isEmpty()

        service.activateUser(new ActivationRequest(username: "alice", tenantGuid: "t1", doNotSendWelcomeEmail: false),
                auth([Roles.ADMIN], [:]))

        assert emailer.sent[0].type == "activation"
        assert emailer.sent[0].email == "alice@trevorism.com"
        assert emailer.sent[0].tenantGuid == "t1"
    }

    @Test
    void testDeactivateUserClearsTheActiveFlag() {
        Map persisted = [:]
        def service = buildServiceWith(repositoryOf([userWithPassword("alice", "secret1")], persisted))

        assert service.deactivateUser(new ActivationRequest(username: "alice", tenantGuid: "t1"), auth([Roles.ADMIN], [:]))
        assert !persisted.updated.active
    }

    @Test
    void testValidateCredentialsAcceptsTheMatchingPassword() {
        def service = buildServiceWith(repositoryOf([userWithPassword("alice", "secret1")]))

        User authenticated = service.authenticate(new TokenRequest(id: "alice", password: "secret1", tenantGuid: "t1")) as User
        assert authenticated.username == "alice"
    }

    @Test
    void testValidateCredentialsUpgradesALegacyHash() {
        Map persisted = [:]
        User legacyUser = userWithPassword("alice", "unused", [salt    : "AAECAwQFBgcICQoLDA0ODw==",
                                                               password: "ggepGvaG0ugxaw2Am2rfVOoOWZECiLafUOQ9+9OZNDRiktz5EtHvoBrZaH43CaHrqsuJ5a2X5NMLWIl8uFJRdw=="])
        def service = buildServiceWith(repositoryOf([legacyUser], persisted))

        assert service.authenticate(new TokenRequest(id: "alice", password: "correct horse", tenantGuid: "t1"))
        SaltedPassword upgraded = new SaltedPassword(persisted.updated.salt, persisted.updated.password)
        assert !HashUtils.needsRehash(upgraded)
        assert HashUtils.validatePasswordsMatch(upgraded, "correct horse")
    }

    @Test
    void testValidateCredentialsLeavesACurrentHashAlone() {
        Map persisted = [:]
        def service = buildServiceWith(repositoryOf([userWithPassword("alice", "secret1")], persisted))

        assert service.authenticate(new TokenRequest(id: "alice", password: "secret1", tenantGuid: "t1"))
        assert !persisted.updated
    }

    @Test
    void testRejectedCredentialsDoNotUpgradeTheHash() {
        Map persisted = [:]
        User legacyUser = userWithPassword("alice", "unused", [salt    : "AAECAwQFBgcICQoLDA0ODw==",
                                                               password: "ggepGvaG0ugxaw2Am2rfVOoOWZECiLafUOQ9+9OZNDRiktz5EtHvoBrZaH43CaHrqsuJ5a2X5NMLWIl8uFJRdw=="])
        def service = buildServiceWith(repositoryOf([legacyUser], persisted))

        assert !service.authenticate(new TokenRequest(id: "alice", password: "wrong", tenantGuid: "t1"))
        assert !persisted.updated
    }

    @Test
    void testValidateCredentialsRejectsTheWrongPassword() {
        def service = buildServiceWith(repositoryOf([userWithPassword("alice", "secret1")]))

        assert !service.authenticate(new TokenRequest(id: "alice", password: "secret2", tenantGuid: "t1"))
    }

    @Test
    void testValidateCredentialsRejectsAnInactiveUser() {
        def service = buildServiceWith(repositoryOf([userWithPassword("alice", "secret1", [active: false])]))

        assert !service.authenticate(new TokenRequest(id: "alice", password: "secret1", tenantGuid: "t1"))
    }

    @Test
    void testValidateCredentialsRejectsAnExpiredUser() {
        User expired = userWithPassword("alice", "secret1",
                [dateExpired: Date.from(Instant.now().minus(1, ChronoUnit.DAYS))])
        def service = buildServiceWith(repositoryOf([expired]))

        assert !service.authenticate(new TokenRequest(id: "alice", password: "secret1", tenantGuid: "t1"))
    }

    @Test
    void testValidateCredentialsRejectsAnUnknownUser() {
        def service = buildServiceWith(repositoryOf([]))

        assert !service.authenticate(new TokenRequest(id: "ghost", password: "secret1", tenantGuid: "t1"))
    }

    @Test
    void testGetCurrentUserReadsTheIdFromTheAuthenticationAndCleansTheResult() {
        def service = buildServiceWith(repositoryOf([userWithPassword("alice", "secret1")]))

        User result = service.getCurrentUser(auth([Roles.USER], [id: "1", tenant: "t1"]))

        assert result.username == "alice"
        assert !result.password
        assert !result.salt
    }

    @Test
    void testCurrentUserWithoutARecordIsNull() {
        def service = buildServiceWith(repositoryWhoseGetFailsWith(404))

        assert service.getCurrentUser(auth([Roles.USER], [id: "app", tenant: "t1"])) == null
    }

    @Test
    void testCurrentUserRethrowsOtherDatastoreFailures() {
        def service = buildServiceWith(repositoryWhoseGetFailsWith(500))

        assertThrows(DataOperationException) { service.getCurrentUser(auth([Roles.USER], [id: "1", tenant: "t1"])) }
    }

    private static Repository<User> repositoryWhoseGetFailsWith(int statusCode) {
        return [get: { String id ->
            throw new DataOperationException("Unable to HTTP GET", new InvalidRequestException(new RuntimeException(), statusCode))
        }] as Repository<User>
    }

    @Test
    void testChangePasswordRejectsTheWrongCurrentPassword() {
        Map persisted = [:]
        def service = buildServiceWith(repositoryOf([userWithPassword("alice", "secret1")], persisted))

        assert !service.changePassword(new ChangePasswordRequest(username: "alice", currentPassword: "wrong",
                desiredPassword: "secret2", tenantGuid: "t1"))
        assert !persisted.updated
    }

    @Test
    void testChangePasswordStoresTheDesiredPasswordAndExtendsExpiry() {
        Map persisted = [:]
        def service = buildServiceWith(repositoryOf([userWithPassword("alice", "secret1")], persisted))

        assert service.changePassword(new ChangePasswordRequest(username: "alice", currentPassword: "secret1",
                desiredPassword: "secret2", tenantGuid: "t1"))

        assert HashUtils.validatePasswordsMatch(
                new SaltedPassword(persisted.updated.salt, persisted.updated.password), "secret2")
        assert persisted.updated.dateExpired.after(Date.from(Instant.now().plus(300, ChronoUnit.DAYS)))
    }

    @Test
    void testChangePasswordStampsCredentialsChangedAt() {
        Map persisted = [:]
        Date beforeChange = Date.from(Instant.now().minusSeconds(1))
        def service = buildServiceWith(repositoryOf([userWithPassword("alice", "secret1")], persisted))

        assert service.changePassword(new ChangePasswordRequest(username: "alice", currentPassword: "secret1",
                desiredPassword: "secret2", tenantGuid: "t1"))

        assert persisted.updated.credentialsChangedAt.after(beforeChange)
    }

    @Test
    void testForgotPasswordStampsCredentialsChangedAt() {
        Map persisted = [:]
        Date beforeReset = Date.from(Instant.now().minusSeconds(1))
        def service = buildServiceWith(repositoryOf([userWithPassword("alice", "secret1")], persisted), new RecordingEmailer())

        service.forgotPassword(new ForgotPasswordRequest(username: "alice", tenantGuid: "t1"))

        assert persisted.updated.credentialsChangedAt.after(beforeReset)
    }

    @Test
    void testGetIdentityReturnsTheMatchingUser() {
        def service = buildServiceWith(repositoryOf([userWithPassword("alice", "secret1")]))

        assert service.getIdentity(new TokenRequest(id: "alice", tenantGuid: "t1")).identifer == "alice"
    }

    @Test
    void testGetIdentityReturnsNullWhenTheUserIsMissing() {
        def service = buildServiceWith(repositoryOf([]))

        assert !service.getIdentity(new TokenRequest(id: "ghost", tenantGuid: "t1"))
    }

    @Test
    void testRepositoryIsScopedToTheRequestedTenant() {
        Map factoryArgs = [:]
        def service = buildServiceWith(repositoryOf([]), new RecordingEmailer(), factoryArgs)

        service.getIdentity(new TokenRequest(id: "alice", tenantGuid: "t9", audience: "example.com"))

        assert factoryArgs.tenantGuid == "t9"
    }

    @Test
    void testActivationRepositoryIsScopedToTheTenant() {
        Map factoryArgs = [:]
        def service = buildServiceWith(repositoryOf([userWithPassword("alice", "secret1")]),
                new RecordingEmailer(), factoryArgs)

        service.activateUser(new ActivationRequest(username: "alice", tenantGuid: "t9"), auth([Roles.ADMIN], [:]))

        assert factoryArgs.tenantGuid == "t9"
    }

    private static TenantAwareUserService buildService() {
        TenantAwareUserService service = new TenantAwareUserService()
        service.generateTokenSecureHttpClientProvider =
                { String tenantId -> {} as SecureHttpClient } as TenantTokenSecureHttpClientProvider
        return service
    }

    private static TenantAwareUserService buildServiceOver(User stored, Closure onUpdate = null) {
        Repository<User> repository = [
                filter: { SimpleFilter f -> stored ? [stored] : [] },
                update: { String id, User user ->
                    onUpdate?.call(user)
                    return user
                }
        ] as Repository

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

    private static TenantAwareUserService buildServiceWith(Repository<User> repository,
                                                           Emailer emailer = new RecordingEmailer(),
                                                           Map factoryArgs = [:],
                                                           Repository<Tenant> tenants = tenantsOf(["t1"])) {
        TenantAwareUserService service = new TenantAwareUserService() {
            @Override
            protected Repository<User> createUserRepository(String tenantGuid) {
                factoryArgs.tenantGuid = tenantGuid
                return repository
            }

            @Override
            protected Repository<Tenant> createTenantRepository() {
                return tenants
            }
        }
        service.generateTokenSecureHttpClientProvider =
                { String tenantId -> {} as SecureHttpClient } as TenantTokenSecureHttpClientProvider
        Field field = TenantAwareUserService.getDeclaredField("emailer")
        field.setAccessible(true)
        field.set(service, emailer)
        return service
    }

    private static Repository<User> repositoryOf(List<User> users, Map recorder = [:], Closure onUpdate = null) {
        return [
                list  : { users },
                get   : { String id -> users.find { it.id == id } },
                filter: { SimpleFilter f -> users.findAll { it[f.field] == f.value } },
                create: { User user ->
                    recorder.created = snapshot(user)
                    return user
                },
                update: { String id, User user ->
                    recorder.updated = snapshot(user)
                    return onUpdate ? onUpdate.call(user) : user
                }
        ] as Repository
    }

    private static Repository<Tenant> tenantsOf(List<String> guids, List<SimpleFilter> lookups = []) {
        return [filter: { SimpleFilter f ->
            lookups << f
            return guids.findAll { it == f.value }.collect { new Tenant(guid: it) }
        }] as Repository<Tenant>
    }

    private static Map snapshot(User user) {
        return [id: user.id, username: user.username, email: user.email, password: user.password,
                salt: user.salt, permissions: user.permissions, active: user.active, admin: user.admin,
                dateCreated: user.dateCreated, dateExpired: user.dateExpired,
                credentialsChangedAt: user.credentialsChangedAt]
    }

    private static User userWithPassword(String username, String rawPassword, Map overrides = [:]) {
        SaltedPassword saltedPassword = HashUtils.createPasswordAndSalt(rawPassword)
        User user = new User(id: "1", username: username, email: "${username}@trevorism.com",
                password: saltedPassword.password, salt: saltedPassword.salt, active: true,
                dateExpired: Date.from(Instant.now().plus(1, ChronoUnit.DAYS)))
        overrides.each { key, value -> user[key] = value }
        return user
    }

    private static Authentication auth(List<String> roles, Map<String, Object> attributes, String name = null) {
        [getRoles: { roles }, getAttributes: { attributes }, getName: { name }] as Authentication
    }

    private static class RecordingEmailer extends Emailer {

        List<Map> sent = []

        RecordingEmailer() {
            super({ String tenantId -> {} as SecureHttpClient } as TenantTokenSecureHttpClientProvider)
        }

        @Override
        boolean sendRegistrationEmailToNotifySiteAdmin(String username, String emailAddress, String tenantGuid) {
            sent << [type: "registration", username: username, email: emailAddress, tenantGuid: tenantGuid]
            return true
        }

        @Override
        boolean sendForgotPasswordEmail(String emailAddress, String username, String newPassword, String tenantGuid) {
            sent << [type: "forgotPassword", email: emailAddress, username: username,
                     password: newPassword, tenantGuid: tenantGuid]
            return true
        }

        @Override
        boolean sendActivationEmail(String emailAddress, String tenantGuid) {
            sent << [type: "activation", email: emailAddress, tenantGuid: tenantGuid]
            return true
        }
    }
}
