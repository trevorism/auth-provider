package com.trevorism.auth.service

import com.trevorism.auth.errors.CredentialStoreException
import com.trevorism.auth.model.*
import com.trevorism.data.FastDatastoreRepository
import com.trevorism.data.Repository
import com.trevorism.data.model.filtering.FilterConstants
import com.trevorism.data.model.filtering.SimpleFilter
import com.trevorism.auth.bean.TenantTokenSecureHttpClientProvider
import io.micronaut.runtime.http.scope.RequestScope
import io.micronaut.security.utils.SecurityService
import org.slf4j.Logger
import org.slf4j.LoggerFactory

@RequestScope
class DefaultUserCredentialService implements UserService {

    private static final Logger log = LoggerFactory.getLogger(DefaultUserCredentialService)
    private Repository<User> repository

    DefaultUserCredentialService(TenantTokenSecureHttpClientProvider tokenSecureHttpClientProvider, SecurityService securityService) {
        repository = new FastDatastoreRepository<>(User, tokenSecureHttpClientProvider.getSecureHttpClient(CallerTenant.of(securityService)))
    }

    @Override
    User getUser(String id) {
        User user = repository.get(id)
        return cleanUser(user)
    }

    @Override
    User deleteUser(String id) {
        User user = repository.delete(id)
        return cleanUser(user)
    }

    @Override
    List<User> listUsers() {
        repository.list().collect {
            cleanUser(it)
        }
    }

    @Override
    Identity getIdentity(String identifier) {
        getUserByUsername(identifier)
    }

    private User getUserByUsername(String username) {
        try {
            return repository.filter(new SimpleFilter("username", FilterConstants.OPERATOR_EQUAL, username.toLowerCase()))[0]
        } catch (Exception e) {
            log.error("Unable to retrieve user credentials from database for user: ${username} with message: ${e.message}")
            throw new CredentialStoreException("Unable to read user credentials", e)
        }
    }

    private static User cleanUser(User user) {
        user?.password = null
        user?.salt = null
        return user
    }

}
