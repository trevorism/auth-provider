package com.trevorism.auth.signing

interface TokenSigner {

    List<SigningKey> publishedKeys()

    String sign(Map<String, Object> claims)
}
