package com.trevorism.auth.signing

import org.junit.jupiter.api.Test

class TokenSignerFactoryTest {

    static final KmsClient KMS = new RestKmsClient()

    @Test
    void testReleasedVersionsOnAppEngineUseKms() {
        assert TokenSignerFactory.usesKms([GAE_ENV: "standard", GAE_VERSION: "3-25-0"])
        assert TokenSignerFactory.create([GAE_ENV: "standard", GAE_VERSION: "3-25-0"], KMS) instanceof KmsTokenSigner
        assert TokenSignerFactory.createRefreshTokenMac([GAE_ENV: "standard", GAE_VERSION: "3-25-0"], KMS) instanceof KmsRefreshTokenMac
    }

    @Test
    void testPullRequestVersionsUseALocalKey() {
        assert !TokenSignerFactory.usesKms([GAE_ENV: "standard", GAE_VERSION: "pr-31"])
        assert TokenSignerFactory.create([GAE_ENV: "standard", GAE_VERSION: "pr-31"], KMS) instanceof LocalTokenSigner
        assert TokenSignerFactory.createRefreshTokenMac([GAE_ENV: "standard", GAE_VERSION: "pr-31"], KMS) instanceof LocalRefreshTokenMac
    }

    @Test
    void testRunningOffAppEngineUsesALocalKey() {
        assert !TokenSignerFactory.usesKms([:])
        assert TokenSignerFactory.create([:], KMS) instanceof LocalTokenSigner
        assert TokenSignerFactory.createRefreshTokenMac([:], KMS) instanceof LocalRefreshTokenMac
    }

    @Test
    void testVersionsThatOnlyLookLikePullRequestsStillUseKms() {
        assert TokenSignerFactory.usesKms([GAE_ENV: "standard", GAE_VERSION: "pr-31-hotfix"])
    }
}
