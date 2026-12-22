package com.trevorism.auth.signing

import groovy.transform.Immutable
import org.slf4j.Logger
import org.slf4j.LoggerFactory

import java.time.Clock
import java.time.Duration
import java.time.Instant

class KmsRefreshTokenMac implements RefreshTokenMac {

    private static final Logger log = LoggerFactory.getLogger(KmsRefreshTokenMac)

    static final String REFRESH_TOKEN_KEY = "projects/trevorism-keys/locations/us-east4/keyRings/token-signing/cryptoKeys/refresh-token"

    private static final String VERSION_PREFIX = "${REFRESH_TOKEN_KEY}/cryptoKeyVersions/"

    private final KmsClient kmsClient
    private final Clock clock
    private volatile LoadedVersions loaded = LoadedVersions.NEVER
    private volatile String lastFailure
    private volatile Instant lastFailureAt = Instant.EPOCH

    KmsRefreshTokenMac(KmsClient kmsClient, Clock clock) {
        this.kmsClient = kmsClient
        this.clock = clock
    }

    @Override
    void refresh() {
        try {
            versionsLoadedWithin(KmsTokenSigner.REFRESH_INTERVAL)
        } catch (SigningException e) {
            log.warn("Refresh token key refresh failed: ${e.message}")
        }
    }

    @Override
    String activeKeyId() {
        return currentVersions().activeKeyId
    }

    @Override
    byte[] sign(String keyId, byte[] signingInput) {
        return kmsClient.macSign(versionName(keyId), signingInput)
    }

    @Override
    boolean verifies(String keyId, byte[] signingInput, byte[] mac) {
        return isKeyId(keyId) && currentVersions().keyIds.contains(keyId) && kmsClient.macVerify(versionName(keyId), signingInput, mac)
    }

    static boolean isKeyId(String keyId) {
        return keyId ==~ /[1-9]\d{0,9}/
    }

    static String versionName(String keyId) {
        if (!isKeyId(keyId)) {
            throw new SigningException("Refresh token key id must be a KMS version number")
        }
        return VERSION_PREFIX + keyId
    }

    static String activeKeyId(Map<String, Instant> enabledVersions, Instant now) {
        if (enabledVersions.isEmpty()) {
            throw new SigningException("No enabled refresh token key versions in ${REFRESH_TOKEN_KEY}")
        }
        List<Map.Entry<String, Instant>> newestFirst = enabledVersions.entrySet().sort(false) { a, b -> b.value <=> a.value }
        Map.Entry<String, Instant> active = newestFirst.find { !it.value.isAfter(now - KmsTokenSigner.PUBLICATION_DELAY) } ?: newestFirst.first()
        return active.key
    }

    private LoadedVersions currentVersions() {
        LoadedVersions current = loaded
        if (current.loadedWithin(KmsTokenSigner.MAX_STALENESS, clock.instant())) {
            return current
        }
        return versionsLoadedWithin(KmsTokenSigner.MAX_STALENESS)
    }

    private synchronized LoadedVersions versionsLoadedWithin(Duration maximumAge) {
        Instant now = clock.instant()
        if (loaded.loadedWithin(maximumAge, now)) {
            return loaded
        }
        if (lastFailure && !now.isAfter(lastFailureAt + KmsTokenSigner.FAILURE_BACKOFF)) {
            throw new SigningException("Not retrying KMS until ${lastFailureAt + KmsTokenSigner.FAILURE_BACKOFF}; last failure: ${lastFailure}")
        }
        try {
            Map<String, Instant> enabledVersions = kmsClient.listEnabledVersions(REFRESH_TOKEN_KEY).collectEntries { String name, Instant createTime ->
                [(keyIdOf(name)): createTime]
            }
            loaded = new LoadedVersions(enabledVersions.keySet() as List<String>, activeKeyId(enabledVersions, now), now)
            lastFailure = null
            return loaded
        } catch (Exception e) {
            lastFailure = e.message
            lastFailureAt = now
            throw e instanceof SigningException ? e : new SigningException("Unable to load refresh token key versions from KMS", e)
        }
    }

    private static String keyIdOf(String versionName) {
        String keyId = versionName.startsWith(VERSION_PREFIX) ? versionName.substring(VERSION_PREFIX.length()) : null
        if (!isKeyId(keyId)) {
            throw new SigningException("Unexpected refresh token key version ${versionName}")
        }
        return keyId
    }

    @Immutable
    private static class LoadedVersions {
        static final LoadedVersions NEVER = new LoadedVersions([], null, Instant.EPOCH)

        List<String> keyIds
        String activeKeyId
        Instant loadedAt

        boolean loadedWithin(Duration maximumAge, Instant now) {
            return activeKeyId && !now.isAfter(loadedAt + maximumAge)
        }
    }
}
