package com.trevorism.auth.filter

import io.micronaut.http.HttpRequest
import io.micronaut.http.HttpResponse
import io.micronaut.http.MutableHttpResponse
import org.junit.jupiter.api.Test

class SecurityHeadersFilterTest {

    @Test
    void testEverySecurityHeaderIsApplied() {
        MutableHttpResponse<?> response = HttpResponse.ok()

        new SecurityHeadersFilter().applySecurityHeaders(HttpRequest.GET("/token"), response)

        assert response.header(SecurityHeadersFilter.CONTENT_TYPE_OPTIONS_HEADER) == "nosniff"
        assert response.header(SecurityHeadersFilter.FRAME_OPTIONS_HEADER) == "DENY"
        assert response.header(SecurityHeadersFilter.REFERRER_POLICY_HEADER) == "no-referrer"
        assert response.header(SecurityHeadersFilter.CONTENT_SECURITY_POLICY_HEADER) == "frame-ancestors 'none'"
        assert response.header(SecurityHeadersFilter.STRICT_TRANSPORT_SECURITY_HEADER) == "max-age=31536000; includeSubDomains"
    }

    @Test
    void testHeadersAreAppliedToErrorResponses() {
        MutableHttpResponse<?> response = HttpResponse.unauthorized()

        new SecurityHeadersFilter().applySecurityHeaders(HttpRequest.GET("/user/me"), response)

        assert response.header(SecurityHeadersFilter.FRAME_OPTIONS_HEADER) == "DENY"
        assert response.header(SecurityHeadersFilter.CONTENT_TYPE_OPTIONS_HEADER) == "nosniff"
    }
}
