package com.trevorism.auth.service

import io.micronaut.security.utils.SecurityService

class CallerTenant {

    static String of(SecurityService securityService) {
        return securityService.authentication.map { it.attributes.get("tenant") as String }.orElse(null)
    }
}
