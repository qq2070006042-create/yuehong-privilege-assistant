package com.ghostlock.app.domain.usecase

import org.junit.Assert.assertEquals
import org.junit.Test

class ProfileSourcePolicyTest {
    @Test
    fun exactBuiltinHasHighestPriority() {
        assertEquals(
            ProfileSource.ExactBuiltin,
            ProfileSourcePolicy.choose(
                exactBuiltinValid = true,
                activeUserValid = true,
                automaticCacheValid = true,
                hasManualOtaUrl = true,
            ),
        )
    }

    @Test
    fun activeLocalProfilePrecedesAutomaticCacheAndOta() {
        assertEquals(
            ProfileSource.ActiveUser,
            ProfileSourcePolicy.choose(false, true, true, true),
        )
    }

    @Test
    fun automaticCachePrecedesOta() {
        assertEquals(
            ProfileSource.AutomaticCache,
            ProfileSourcePolicy.choose(false, false, true, true),
        )
    }

    @Test
    fun manualUrlPrecedesRomV2() {
        assertEquals(
            ProfileSource.ManualOta,
            ProfileSourcePolicy.choose(false, false, false, true),
        )
    }

    @Test
    fun emptyOtaInputFallsBackToRomV2() {
        assertEquals(
            ProfileSource.RomV2,
            ProfileSourcePolicy.choose(false, false, false, false),
        )
    }
}
