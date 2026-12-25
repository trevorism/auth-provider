package com.trevorism.auth.service

import io.micronaut.context.annotation.ConfigurationProperties

@ConfigurationProperties("trevorism.provisioning")
class ProvisioningConfiguration {
    List<String> tenantAdminGrantors = []
}
