package com.trevorism.auth.service

import com.trevorism.auth.errors.AuthException
import com.trevorism.secure.Roles
import io.micronaut.security.authentication.Authentication

class PlatformAccounts {

    static void requireAdministrator(Authentication caller, String targetTenantGuid) {
        if (!targetTenantGuid && !(Roles.ADMIN in caller.roles)) {
            throw new AuthException("Only platform administrators may manage platform accounts")
        }
    }

    static void refuseAppCallers(Authentication caller) {
        if (Roles.SYSTEM in caller.roles) {
            throw new AuthException("Apps cannot read user accounts, only administrator users may do this.")
        }
    }
}
