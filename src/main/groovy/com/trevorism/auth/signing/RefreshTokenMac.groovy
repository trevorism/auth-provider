package com.trevorism.auth.signing

interface RefreshTokenMac {

    void refresh()

    String activeKeyId()

    byte[] sign(String keyId, byte[] signingInput)

    boolean verifies(String keyId, byte[] signingInput, byte[] mac)
}
