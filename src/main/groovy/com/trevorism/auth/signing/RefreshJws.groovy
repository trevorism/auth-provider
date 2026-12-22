package com.trevorism.auth.signing

import com.google.gson.Gson
import com.google.gson.GsonBuilder
import com.google.gson.ToNumberPolicy

import java.nio.charset.StandardCharsets

class RefreshJws {

    static final String ALGORITHM = "HS256"
    static final String REFRESH_TOKEN_TYPE = "rt+jwt"
    static final int MAC_LENGTH = 32

    private static final Gson gson = new GsonBuilder().setObjectToNumberStrategy(ToNumberPolicy.LONG_OR_DOUBLE).create()

    static String compact(Map<String, Object> claims, RefreshTokenMac refreshTokenMac) {
        String keyId = refreshTokenMac.activeKeyId()
        Map<String, String> header = [alg: ALGORITHM, typ: REFRESH_TOKEN_TYPE, kid: keyId]
        String signingInput = encodeJson(header) + "." + encodeJson(claims)
        byte[] mac = refreshTokenMac.sign(keyId, signingInput.getBytes(StandardCharsets.US_ASCII))
        return signingInput + "." + RsaJws.encode(mac)
    }

    static boolean carriesKeyId(String token) {
        try {
            return decodeJson(token.substring(0, token.indexOf('.'))).containsKey("kid")
        } catch (Exception ignored) {
            return false
        }
    }

    static Map<String, Object> verifiedClaims(String token, RefreshTokenMac refreshTokenMac) {
        String[] parts = token.split("\\.", -1)
        if (parts.length != 3) {
            throw new IllegalArgumentException("Refresh token is not a compact JWS")
        }
        Map<String, Object> header = decodeJson(parts[0])
        if (header.alg != ALGORITHM || header.typ != REFRESH_TOKEN_TYPE || !(header.kid instanceof String)) {
            throw new IllegalArgumentException("Refresh token header must be ${REFRESH_TOKEN_TYPE} ${ALGORITHM} with a key id")
        }
        byte[] mac = Base64.urlDecoder.decode(parts[2])
        if (mac.length != MAC_LENGTH) {
            throw new IllegalArgumentException("Refresh token MAC must be ${MAC_LENGTH} bytes")
        }
        byte[] signingInput = "${parts[0]}.${parts[1]}".getBytes(StandardCharsets.US_ASCII)
        if (!refreshTokenMac.verifies(header.kid as String, signingInput, mac)) {
            throw new IllegalArgumentException("Refresh token MAC does not verify")
        }
        return decodeJson(parts[1])
    }

    private static String encodeJson(Map value) {
        return RsaJws.encode(gson.toJson(value).getBytes(StandardCharsets.UTF_8))
    }

    private static Map<String, Object> decodeJson(String segment) {
        Map<String, Object> decoded = gson.fromJson(new String(Base64.urlDecoder.decode(segment), StandardCharsets.UTF_8), Map)
        if (decoded == null) {
            throw new IllegalArgumentException("Refresh token segment is empty")
        }
        return decoded
    }
}
