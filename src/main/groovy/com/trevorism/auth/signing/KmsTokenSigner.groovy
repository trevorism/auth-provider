package com.trevorism.auth.signing

import groovy.transform.Immutable
import org.slf4j.Logger
import org.slf4j.LoggerFactory

import java.security.MessageDigest
import java.time.Clock
import java.time.Duration
import java.time.Instant

class KmsTokenSigner implements TokenSigner {

    private static final Logger log = LoggerFactory.getLogger(KmsTokenSigner)

    static final String ACCESS_TOKEN_KEY = "projects/trevorism-keys/locations/us-east4/keyRings/token-signing/cryptoKeys/access-token"
    static final Duration PUBLICATION_DELAY = Duration.ofHours(1)
    static final Duration REFRESH_INTERVAL = Duration.ofMinutes(5)
    static final Duration MAX_STALENESS = Duration.ofHours(1)
    static final Duration FAILURE_BACKOFF = Duration.ofSeconds(30)

    private final KmsClient kmsClient
    private final Clock clock
    private volatile LoadedKeys loaded = LoadedKeys.NEVER
    private volatile String lastFailure
    private volatile Instant lastFailureAt = Instant.EPOCH

    KmsTokenSigner(KmsClient kmsClient, Clock clock) {
        this.kmsClient = kmsClient
        this.clock = clock
    }

    @Override
    List<SigningKey> publishedKeys() {
        LoadedKeys current = loaded
        if (current.loadedWithin(MAX_STALENESS, clock.instant())) {
            return current.keys
        }
        return keysLoadedWithin(MAX_STALENESS)
    }

    @Override
    void refresh() {
        try {
            keysLoadedWithin(REFRESH_INTERVAL)
        } catch (SigningException e) {
            log.warn("Signing key refresh failed: ${e.message}")
        }
    }

    @Override
    String sign(Map<String, Object> claims) {
        SigningKey activeKey = activeKey(publishedKeys(), clock.instant())
        return RsaJws.compact(claims, activeKey) { byte[] signingInput ->
            kmsClient.asymmetricSign(activeKey.version, MessageDigest.getInstance("SHA-256").digest(signingInput))
        }
    }

    static SigningKey activeKey(List<SigningKey> keys, Instant now) {
        if (keys.isEmpty()) {
            throw new SigningException("No enabled signing key versions in ${ACCESS_TOKEN_KEY}")
        }
        List<SigningKey> newestFirst = keys.sort(false) { a, b -> b.createTime <=> a.createTime }
        return newestFirst.find { !it.createTime.isAfter(now - PUBLICATION_DELAY) } ?: newestFirst.first()
    }

    private synchronized List<SigningKey> keysLoadedWithin(Duration maximumAge) {
        Instant now = clock.instant()
        if (loaded.loadedWithin(maximumAge, now)) {
            return loaded.keys
        }
        if (lastFailure && !now.isAfter(lastFailureAt + FAILURE_BACKOFF)) {
            throw new SigningException("Not retrying KMS until ${lastFailureAt + FAILURE_BACKOFF}; last failure: ${lastFailure}")
        }
        try {
            loaded = new LoadedKeys(loadEnabledKeys(), now)
            lastFailure = null
            return loaded.keys
        } catch (Exception e) {
            lastFailure = e.message
            lastFailureAt = now
            throw e instanceof SigningException ? e : new SigningException("Unable to load signing keys from KMS", e)
        }
    }

    private List<SigningKey> loadEnabledKeys() {
        return kmsClient.listEnabledVersions(ACCESS_TOKEN_KEY).collect { String version, Instant createTime ->
            SigningKey.of(version, createTime, kmsClient.getPublicKey(version))
        }
    }

    @Immutable
    private static class LoadedKeys {
        static final LoadedKeys NEVER = new LoadedKeys([], Instant.EPOCH)

        List<SigningKey> keys
        Instant loadedAt

        boolean loadedWithin(Duration maximumAge, Instant now) {
            return !now.isAfter(loadedAt + maximumAge)
        }
    }
}
