package com.trevorism.auth.signing

import groovy.transform.Immutable

import java.security.interfaces.RSAPublicKey
import java.time.Instant

@Immutable(knownImmutableClasses = [RSAPublicKey])
class SigningKey {
    String kid
    String version
    Instant createTime
    RSAPublicKey publicKey

    static SigningKey of(String version, Instant createTime, RSAPublicKey publicKey) {
        return new SigningKey(Jwks.thumbprint(publicKey), version, createTime, publicKey)
    }
}
