package com.trevorism.auth.bean

import com.google.gson.Gson
import groovy.transform.Immutable

import java.nio.charset.StandardCharsets
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.util.concurrent.ConcurrentHashMap
import java.util.function.Supplier

class ExpiringTokenCache {

    static final Duration REUSE_MARGIN = Duration.ofMinutes(1)
    static final int MAX_ENTRIES = 256

    private static final Gson gson = new Gson()

    private final Clock clock
    private final Map<Object, CachedToken> tokens = new ConcurrentHashMap<>()

    ExpiringTokenCache(Clock clock) {
        this.clock = clock
    }

    String get(Object key, Supplier<String> issue) {
        Instant now = clock.instant()
        CachedToken cached = tokens.get(key)
        if (cached && now.isBefore(cached.reuseUntil)) {
            return cached.token
        }
        String token = issue.get()
        store(key, token, now)
        return token
    }

    int size() {
        return tokens.size()
    }

    static Instant expiryOf(String token) {
        try {
            String payload = new String(Base64.urlDecoder.decode(token.split("\\.")[1]), StandardCharsets.UTF_8)
            return Instant.ofEpochSecond((gson.fromJson(payload, Map).exp as Number).longValue())
        } catch (Exception ignored) {
            return Instant.EPOCH
        }
    }

    private synchronized void store(Object key, String token, Instant now) {
        if (tokens.size() >= MAX_ENTRIES) {
            tokens.values().removeIf { CachedToken it -> !now.isBefore(it.reuseUntil) }
        }
        while (tokens.size() >= MAX_ENTRIES) {
            tokens.remove(tokens.min { it.value.reuseUntil }.key)
        }
        tokens.put(key, new CachedToken(token, expiryOf(token) - REUSE_MARGIN))
    }

    @Immutable
    private static class CachedToken {
        String token
        Instant reuseUntil
    }
}
