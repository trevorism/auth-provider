package com.trevorism.auth.signing

import groovy.transform.Immutable

import java.time.Clock
import java.time.Duration
import java.time.Instant

class KmsRefreshTokenMac implements RefreshTokenMac {

    static final String REFRESH_TOKEN_KEY = "projects/trevorism-keys/locations/us-east4/keyRings/token-signing/cryptoKeys/refresh-token"
    static final Duration VERSIONS_LIFETIME = Duration.ofMinutes(5)

    private static final String VERSION_PREFIX = "${REFRESH_TOKEN_KEY}/cryptoKeyVersions/"

    private final KmsClient kmsClient
    private final Clock clock
    private volatile LoadedVersions loaded = LoadedVersions.NEVER

    KmsRefreshTokenMac(KmsClient kmsClient, Clock clock) {
        this.kmsClient = kmsClient
        this.clock = clock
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
        if (current.loadedWithin(VERSIONS_LIFETIME, clock.instant())) {
            return current
        }
        return reload()
    }

    private synchronized LoadedVersions reload() {
        Instant now = clock.instant()
        if (loaded.loadedWithin(VERSIONS_LIFETIME, now)) {
            return loaded
        }
        Map<String, Instant> enabledVersions = kmsClient.listEnabledVersions(REFRESH_TOKEN_KEY).collectEntries { String name, Instant createTime ->
            [(keyIdOf(name)): createTime]
        }
        loaded = new LoadedVersions(enabledVersions.keySet() as List<String>, activeKeyId(enabledVersions, now), now)
        return loaded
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
