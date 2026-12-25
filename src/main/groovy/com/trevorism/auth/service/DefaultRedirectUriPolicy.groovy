package com.trevorism.auth.service

import com.trevorism.auth.bean.TenantTokenSecureHttpClientProvider
import com.trevorism.auth.model.App
import com.trevorism.auth.model.Tenant
import com.trevorism.data.FastDatastoreRepository
import com.trevorism.data.Repository
import com.trevorism.https.SecureHttpClient
import jakarta.inject.Inject
import org.slf4j.Logger
import org.slf4j.LoggerFactory

import java.time.Duration
import java.time.Instant
import java.util.regex.Pattern

@jakarta.inject.Singleton
class DefaultRedirectUriPolicy implements RedirectUriPolicy {

    private static final Logger log = LoggerFactory.getLogger(DefaultRedirectUriPolicy)

    static final String CALLBACK_PATH = "/api/auth/callback"
    static final String PLATFORM_DOMAIN = "trevorism.com"
    static final List<String> LOCAL_HOSTS = ["localhost", "127.0.0.1"]
    static final String APPSPOT_SUFFIX = ".appspot.com"
    static final String REGIONAL_SUFFIX = ".r"
    static final String SERVICE_SEPARATOR = "-dot-"
    static final int MAX_HOST_LENGTH = 253
    private static final Pattern HOST_LABEL = Pattern.compile('[a-z0-9-]+')
    private static final Pattern REGION_LABEL = Pattern.compile('[a-z0-9]+')
    private static final Duration CACHE_DURATION = Duration.ofMinutes(5)
    private static final Duration FAILURE_RETRY_DURATION = Duration.ofSeconds(30)

    @Inject
    HandoffConfiguration configuration

    private Repository<Tenant> tenantRepository
    private Repository<App> appRepository
    private List<String> cachedTenantDomains = []
    private List<String> cachedReplyUrls = []
    private Instant nextRefreshAt = Instant.EPOCH

    DefaultRedirectUriPolicy(TenantTokenSecureHttpClientProvider tokenSecureHttpClientProvider) {
        SecureHttpClient secureHttpClient = tokenSecureHttpClientProvider.getSecureHttpClient(null)
        tenantRepository = new FastDatastoreRepository<>(Tenant, secureHttpClient)
        appRepository = new FastDatastoreRepository<>(App, secureHttpClient)
    }

    @Override
    boolean isAllowed(String redirectUri) {
        URI uri = parse(redirectUri)
        if (!uri) {
            return false
        }
        String host = uri.host?.toLowerCase()
        String scheme = uri.scheme?.toLowerCase()
        if (!host || !scheme || uri.rawPath != CALLBACK_PATH || uri.rawQuery != null || uri.rawFragment != null || uri.rawUserInfo != null) {
            return isRegisteredReplyUrl(redirectUri)
        }
        if (LOCAL_HOSTS.contains(host)) {
            return scheme in ["http", "https"]
        }
        if (scheme != "https") {
            return isRegisteredReplyUrl(redirectUri)
        }
        return isUnderDomain(host, PLATFORM_DOMAIN) ||
                isTenantDomain(host) ||
                isKnownAppspotProject(host) ||
                isRegisteredReplyUrl(redirectUri)
    }

    private static URI parse(String redirectUri) {
        if (!redirectUri) {
            return null
        }
        try {
            return new URI(redirectUri)
        } catch (URISyntaxException ignored) {
            return null
        }
    }

    static boolean isUnderDomain(String host, String domain) {
        String normalizedDomain = domain?.toLowerCase()?.trim()
        if (!normalizedDomain) {
            return false
        }
        return host == normalizedDomain || host.endsWith(".${normalizedDomain}")
    }

    private boolean isTenantDomain(String host) {
        refreshCacheIfStale()
        return cachedTenantDomains.any { isUnderDomain(host, it) }
    }

    private List<String> permittedTenantDomains(List<String> registeredDomains) {
        List<String> permitted = configuration.tenantDomains.collect { it?.toLowerCase()?.trim() }.findAll { it }
        if (!permitted) {
            return []
        }
        return registeredDomains.findAll { permitted.contains(it) }
    }

    private boolean isKnownAppspotProject(String host) {
        String project = appspotProject(host)
        return project && configuration.gcpProjects.contains(project)
    }

    static String appspotProject(String host) {
        if (!host || host.length() > MAX_HOST_LENGTH || !host.endsWith(APPSPOT_SUFFIX)) {
            return null
        }
        String services = withoutRegion(host.substring(0, host.length() - APPSPOT_SUFFIX.length()))
        if (services == null) {
            return null
        }
        List<String> labels = services.split(SERVICE_SEPARATOR, -1) as List<String>
        if (labels.any { !HOST_LABEL.matcher(it).matches() }) {
            return null
        }
        return labels.last()
    }

    private static String withoutRegion(String labels) {
        if (!labels.endsWith(REGIONAL_SUFFIX)) {
            return labels
        }
        String withoutRegionalSuffix = labels.substring(0, labels.length() - REGIONAL_SUFFIX.length())
        int regionStart = withoutRegionalSuffix.lastIndexOf('.')
        if (regionStart < 0 || !REGION_LABEL.matcher(withoutRegionalSuffix.substring(regionStart + 1)).matches()) {
            return null
        }
        return withoutRegionalSuffix.substring(0, regionStart)
    }

    private boolean isRegisteredReplyUrl(String redirectUri) {
        refreshCacheIfStale()
        return cachedReplyUrls.contains(redirectUri)
    }

    private synchronized void refreshCacheIfStale() {
        if (Instant.now().isBefore(nextRefreshAt)) {
            return
        }
        try {
            List<String> registeredDomains = tenantRepository.list().collect { it.domain?.toLowerCase()?.trim() }.findAll { it }
            cachedTenantDomains = permittedTenantDomains(registeredDomains)
            cachedReplyUrls = appRepository.list().findAll { it.active }.collectMany { it.replyUrls ?: [] }
            nextRefreshAt = Instant.now().plus(CACHE_DURATION)
        } catch (Exception e) {
            nextRefreshAt = Instant.now().plus(FAILURE_RETRY_DURATION)
            log.warn("Unable to load tenants and apps for redirect allowlist, retrying in ${FAILURE_RETRY_DURATION.seconds}s: ${e.message}")
        }
    }
}
