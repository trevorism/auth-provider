package com.trevorism.auth.signing

import java.security.MessageDigest
import java.time.Clock
import java.time.Duration
import java.time.Instant

class KmsTokenSigner implements TokenSigner {

    static final String ACCESS_TOKEN_KEY = "projects/trevorism-keys/locations/us-east4/keyRings/token-signing/cryptoKeys/access-token"
    static final Duration PUBLICATION_DELAY = Duration.ofHours(1)
    static final Duration CACHE_LIFETIME = Duration.ofMinutes(5)
    static final Duration FAILURE_BACKOFF = Duration.ofSeconds(30)

    private final KmsClient kmsClient
    private final Clock clock
    private volatile List<SigningKey> cachedKeys = []
    private volatile Instant cachedAt = Instant.EPOCH
    private volatile String lastFailure
    private volatile Instant lastFailureAt = Instant.EPOCH

    KmsTokenSigner(KmsClient kmsClient, Clock clock) {
        this.kmsClient = kmsClient
        this.clock = clock
    }

    @Override
    List<SigningKey> publishedKeys() {
        Instant now = clock.instant()
        if (!cachedKeys.isEmpty() && !now.isAfter(cachedAt + CACHE_LIFETIME)) {
            return cachedKeys
        }
        if (lastFailure && !now.isAfter(lastFailureAt + FAILURE_BACKOFF)) {
            throw new SigningException("Not retrying KMS until ${lastFailureAt + FAILURE_BACKOFF}; last failure: ${lastFailure}")
        }
        try {
            cachedKeys = loadEnabledKeys()
            cachedAt = now
            lastFailure = null
            return cachedKeys
        } catch (Exception e) {
            lastFailure = e.message
            lastFailureAt = now
            throw e instanceof SigningException ? e : new SigningException("Unable to load signing keys from KMS", e)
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

    private List<SigningKey> loadEnabledKeys() {
        return kmsClient.listEnabledVersions(ACCESS_TOKEN_KEY).collect { String version, Instant createTime ->
            SigningKey.of(version, createTime, kmsClient.getPublicKey(version))
        }
    }
}
