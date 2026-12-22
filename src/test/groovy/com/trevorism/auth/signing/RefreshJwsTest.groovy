package com.trevorism.auth.signing

import com.google.gson.Gson
import org.junit.jupiter.api.Test

import java.nio.charset.StandardCharsets

import static org.junit.jupiter.api.Assertions.assertThrows

class RefreshJwsTest {

    static final LocalRefreshTokenMac REFRESH_MAC = new LocalRefreshTokenMac()
    static final RefreshTokenMac ACCEPTS_EVERY_MAC = [verifies: { String keyId, byte[] input, byte[] mac -> true }] as RefreshTokenMac
    static final String ANY_MAC = RsaJws.encode(new byte[RefreshJws.MAC_LENGTH])

    @Test
    void testRoundTripsClaimsWithWholeNumbers() {
        String token = RefreshJws.compact([sub: "alice", iat: 1766404800L, aud: ["refresh_auth.trevorism.com"]], REFRESH_MAC)

        Map<String, Object> claims = RefreshJws.verifiedClaims(token, REFRESH_MAC)

        assert claims == [sub: "alice", iat: 1766404800L, aud: ["refresh_auth.trevorism.com"]]
        assert claims.iat instanceof Long
    }

    @Test
    void testHeaderNamesTheKeyThatSignedIt() {
        String token = RefreshJws.compact([sub: "alice"], REFRESH_MAC)
        assert decode(token.tokenize(".")[0]) == [alg: "HS256", typ: "rt+jwt", kid: LocalRefreshTokenMac.LOCAL_KEY_ID]
    }

    @Test
    void testTellsTokensWithAKeyIdApart() {
        assert RefreshJws.carriesKeyId(RefreshJws.compact([sub: "alice"], REFRESH_MAC))
        assert !RefreshJws.carriesKeyId(segment([alg: "HS512"]) + ".e30.c2ln")
        assert !RefreshJws.carriesKeyId("not a token")
        assert !RefreshJws.carriesKeyId("!!!.e30.c2ln")
        assert !RefreshJws.carriesKeyId("")
    }

    @Test
    void testRefusesHeadersThatAreNotRefreshTokens() {
        String[] parts = RefreshJws.compact([sub: "alice"], REFRESH_MAC).split("\\.")
        [
                [alg: "RS256", typ: "rt+jwt", kid: "local"],
                [alg: "none", typ: "rt+jwt", kid: "local"],
                [alg: "HS256", typ: "at+jwt", kid: "local"],
                [alg: "HS256", kid: "local"],
                [alg: "HS256", typ: "rt+jwt"],
                [alg: "HS256", typ: "rt+jwt", kid: 1]
        ].each { Map header ->
            assertThrows(IllegalArgumentException, () -> RefreshJws.verifiedClaims("${segment(header)}.${parts[1]}.${parts[2]}", REFRESH_MAC))
        }
    }

    @Test
    void testRefusesHeadersThatAreNotRefreshTokensEvenWhenTheMacVerifies() {
        [
                [alg: "RS256", typ: "rt+jwt", kid: "1"],
                [alg: "none", typ: "rt+jwt", kid: "1"],
                [typ: "rt+jwt", kid: "1"],
                [alg: "HS256", typ: "at+jwt", kid: "1"],
                [alg: "HS256", kid: "1"],
                [alg: "HS256", typ: "rt+jwt"],
                [alg: "HS256", typ: "rt+jwt", kid: 1]
        ].each { Map header ->
            String token = "${segment(header)}.${segment([sub: "alice"])}.${ANY_MAC}"
            assertThrows(IllegalArgumentException, () -> RefreshJws.verifiedClaims(token, ACCEPTS_EVERY_MAC))
        }
        assert RefreshJws.verifiedClaims("${segment([alg: "HS256", typ: "rt+jwt", kid: "1"])}.${segment([sub: "alice"])}.${ANY_MAC}", ACCEPTS_EVERY_MAC) == [sub: "alice"]
    }

    @Test
    void testRefusesMacsOfTheWrongLengthWithoutAskingTheKey() {
        int verifications = 0
        RefreshTokenMac countingMac = [verifies: { String keyId, byte[] input, byte[] mac -> verifications++; true }] as RefreshTokenMac
        String signingInput = "${segment([alg: "HS256", typ: "rt+jwt", kid: "1"])}.${segment([sub: "alice"])}"

        [31, 33, 0].each { int length ->
            assertThrows(IllegalArgumentException, () -> RefreshJws.verifiedClaims("${signingInput}.${RsaJws.encode(new byte[length])}", countingMac))
        }
        assert verifications == 0
    }

    @Test
    void testRefusesAMacOverDifferentContent() {
        String[] parts = RefreshJws.compact([sub: "alice"], REFRESH_MAC).split("\\.")
        String otherClaims = segment([sub: "admin"])

        assertThrows(IllegalArgumentException, () -> RefreshJws.verifiedClaims("${parts[0]}.${otherClaims}.${parts[2]}", REFRESH_MAC))
        assertThrows(IllegalArgumentException, () -> RefreshJws.verifiedClaims("${parts[0]}.${parts[1]}.", REFRESH_MAC))
    }

    @Test
    void testRefusesTokensWithoutThreeSegments() {
        String token = RefreshJws.compact([sub: "alice"], REFRESH_MAC)

        assertThrows(IllegalArgumentException, () -> RefreshJws.verifiedClaims(token.substring(0, token.lastIndexOf('.')), REFRESH_MAC))
        assertThrows(IllegalArgumentException, () -> RefreshJws.verifiedClaims(token + ".extra", REFRESH_MAC))
    }

    private static String segment(Map value) {
        return RsaJws.encode(new Gson().toJson(value).getBytes(StandardCharsets.UTF_8))
    }

    private static Map decode(String segment) {
        return new Gson().fromJson(new String(Base64.urlDecoder.decode(segment), StandardCharsets.UTF_8), Map)
    }
}
