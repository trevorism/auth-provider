package com.trevorism.auth.signing

import com.google.gson.Gson
import com.trevorism.JwksSource

class TrustedKeysSource implements JwksSource {

    private static final Gson gson = new Gson()

    private final TokenSigner tokenSigner
    private final JwksSource productionKeys

    TrustedKeysSource(TokenSigner tokenSigner, JwksSource productionKeys) {
        this.tokenSigner = tokenSigner
        this.productionKeys = productionKeys
    }

    @Override
    String fetchJwks() throws IOException {
        List<Map> keys = tokenSigner.publishedKeys().collect { Jwks.toJwk(it) as Map }
        if (productionKeys) {
            List<Map> published = gson.fromJson(productionKeys.fetchJwks(), Map)?.keys as List<Map>
            if (published == null) {
                throw new IOException("Production key set has no keys member")
            }
            keys.addAll(published)
        }
        return gson.toJson([keys: keys])
    }
}
