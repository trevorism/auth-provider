package com.trevorism.auth.signing

interface TokenSigner {

    List<SigningKey> publishedKeys()

    void refresh()

    String sign(Map<String, Object> claims)
}
