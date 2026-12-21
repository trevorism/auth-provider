package com.trevorism.auth.signing

import org.junit.jupiter.api.Test

class TokenSignerFactoryTest {

    @Test
    void testReleasedVersionsOnAppEngineUseKms() {
        assert TokenSignerFactory.usesKms([GAE_ENV: "standard", GAE_VERSION: "3-25-0"])
        assert TokenSignerFactory.create([GAE_ENV: "standard", GAE_VERSION: "3-25-0"]) instanceof KmsTokenSigner
    }

    @Test
    void testPullRequestVersionsUseALocalKey() {
        assert !TokenSignerFactory.usesKms([GAE_ENV: "standard", GAE_VERSION: "pr-31"])
        assert TokenSignerFactory.create([GAE_ENV: "standard", GAE_VERSION: "pr-31"]) instanceof LocalTokenSigner
    }

    @Test
    void testRunningOffAppEngineUsesALocalKey() {
        assert !TokenSignerFactory.usesKms([:])
        assert TokenSignerFactory.create([:]) instanceof LocalTokenSigner
    }

    @Test
    void testVersionsThatOnlyLookLikePullRequestsStillUseKms() {
        assert TokenSignerFactory.usesKms([GAE_ENV: "standard", GAE_VERSION: "pr-31-hotfix"])
    }
}
