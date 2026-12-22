package com.trevorism.auth.bean

import com.google.gson.Gson
import com.trevorism.auth.signing.KmsRefreshTokenMacTest
import com.trevorism.auth.signing.RsaJws
import org.junit.jupiter.api.Test

import java.nio.charset.StandardCharsets
import java.time.Duration
import java.time.Instant

class ExpiringTokenCacheTest {

    static final Instant NOW = Instant.parse("2026-12-22T12:00:00Z")

    private final KmsRefreshTokenMacTest.MutableClock clock = new KmsRefreshTokenMacTest.MutableClock(NOW)
    private final ExpiringTokenCache cache = new ExpiringTokenCache(clock)
    private int issued = 0

    @Test
    void testReusesATokenUntilAMinuteBeforeItExpires() {
        String first = cache.get("key") { tokenExpiringAt(NOW.plus(Duration.ofMinutes(15))) }

        clock.now = NOW.plus(Duration.ofMinutes(14)).minusSeconds(1)
        assert cache.get("key") { tokenExpiringAt(NOW.plus(Duration.ofHours(1))) } == first

        clock.now = NOW.plus(Duration.ofMinutes(14))
        assert cache.get("key") { tokenExpiringAt(NOW.plus(Duration.ofHours(1))) } != first
        assert issued == 2
    }

    @Test
    void testKeepsTokensForDifferentKeysApart() {
        String first = cache.get(["t1", null]) { tokenExpiringAt(NOW.plus(Duration.ofMinutes(15))) }
        String second = cache.get(["t2", null]) { tokenExpiringAt(NOW.plus(Duration.ofMinutes(15))) }

        assert first != second
        assert cache.get(["t1", null]) { tokenExpiringAt(NOW) } == first
    }

    @Test
    void testNeverReusesATokenWhoseExpiryItCannotRead() {
        cache.get("key") { issued++; "opaque" }
        cache.get("key") { issued++; "opaque" }

        assert issued == 2
        assert ExpiringTokenCache.expiryOf("opaque") == Instant.EPOCH
        assert ExpiringTokenCache.expiryOf("a.${RsaJws.encode('{}'.bytes)}.c") == Instant.EPOCH
    }

    @Test
    void testDoesNotCacheWhenIssuingFails() {
        try {
            cache.get("key") { throw new IllegalStateException("auth is down") }
        } catch (IllegalStateException ignored) {
        }
        assert cache.size() == 0
    }

    @Test
    void testStaysBoundedByDroppingExpiredTokensFirst() {
        cache.get("expiring") { tokenExpiringAt(NOW.plusSeconds(30)) }
        (1..<ExpiringTokenCache.MAX_ENTRIES).each { int i -> cache.get(i) { tokenExpiringAt(NOW.plus(Duration.ofHours(1))) } }
        assert cache.size() == ExpiringTokenCache.MAX_ENTRIES

        cache.get("one more") { tokenExpiringAt(NOW.plus(Duration.ofHours(1))) }

        assert cache.size() == ExpiringTokenCache.MAX_ENTRIES
        int before = issued
        cache.get(1) { tokenExpiringAt(NOW.plus(Duration.ofHours(1))) }
        assert issued == before
    }

    @Test
    void testWhenFullOfUsableTokensDropsOnlyTheOneExpiringSoonest() {
        cache.get("soonest") { tokenExpiringAt(NOW.plus(Duration.ofMinutes(10))) }
        (1..<ExpiringTokenCache.MAX_ENTRIES).each { int i -> cache.get(i) { tokenExpiringAt(NOW.plus(Duration.ofHours(1))) } }

        cache.get("one more") { tokenExpiringAt(NOW.plus(Duration.ofHours(1))) }

        assert cache.size() == ExpiringTokenCache.MAX_ENTRIES
        int before = issued
        (1..<ExpiringTokenCache.MAX_ENTRIES).each { int i -> cache.get(i) { tokenExpiringAt(NOW.plus(Duration.ofHours(1))) } }
        assert issued == before
        cache.get("soonest") { tokenExpiringAt(NOW.plus(Duration.ofHours(1))) }
        assert issued == before + 1
    }

    private String tokenExpiringAt(Instant expiry) {
        issued++
        String claims = new Gson().toJson([exp: expiry.epochSecond, jti: issued])
        return "header.${RsaJws.encode(claims.getBytes(StandardCharsets.UTF_8))}.signature"
    }
}
