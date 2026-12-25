package com.trevorism.auth.filter

import io.micronaut.http.HttpRequest
import io.micronaut.http.MutableHttpResponse
import io.micronaut.http.annotation.ResponseFilter
import io.micronaut.http.annotation.ServerFilter

@ServerFilter("/**")
class SecurityHeadersFilter {

    static final String CONTENT_TYPE_OPTIONS_HEADER = "X-Content-Type-Options"
    static final String FRAME_OPTIONS_HEADER = "X-Frame-Options"
    static final String REFERRER_POLICY_HEADER = "Referrer-Policy"
    static final String CONTENT_SECURITY_POLICY_HEADER = "Content-Security-Policy"
    static final String STRICT_TRANSPORT_SECURITY_HEADER = "Strict-Transport-Security"

    static final String NO_SNIFF = "nosniff"
    static final String DENY = "DENY"
    static final String NO_REFERRER = "no-referrer"
    static final String NO_FRAME_ANCESTORS = "frame-ancestors 'none'"
    static final String ONE_YEAR_OF_HTTPS = "max-age=31536000; includeSubDomains"

    @ResponseFilter
    void applySecurityHeaders(HttpRequest<?> request, MutableHttpResponse<?> response) {
        response.getHeaders()
                .set(CONTENT_TYPE_OPTIONS_HEADER, NO_SNIFF)
                .set(FRAME_OPTIONS_HEADER, DENY)
                .set(REFERRER_POLICY_HEADER, NO_REFERRER)
                .set(CONTENT_SECURITY_POLICY_HEADER, NO_FRAME_ANCESTORS)
                .set(STRICT_TRANSPORT_SECURITY_HEADER, ONE_YEAR_OF_HTTPS)
    }
}
