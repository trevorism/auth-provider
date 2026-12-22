package com.trevorism.auth.signing

import java.security.interfaces.RSAPublicKey
import java.time.Instant

interface KmsClient {

    Map<String, Instant> listEnabledVersions(String cryptoKeyName)

    RSAPublicKey getPublicKey(String versionName)

    byte[] asymmetricSign(String versionName, byte[] sha256Digest)

    byte[] macSign(String versionName, byte[] data)

    boolean macVerify(String versionName, byte[] data, byte[] mac)
}
