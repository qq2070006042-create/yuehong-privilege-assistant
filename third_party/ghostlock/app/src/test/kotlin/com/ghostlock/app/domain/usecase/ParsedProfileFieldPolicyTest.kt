package com.ghostlock.app.domain.usecase

import org.junit.Assert.assertEquals
import org.junit.Test

class ParsedProfileFieldPolicyTest {
    @Test
    fun nativeDerivedKernelPhysLoadDoesNotBlockRun() {
        assertEquals(
            emptySet<String>(),
            ParsedProfileFieldPolicy.blockingFields(setOf("kernel_phys_load")),
        )
    }

    @Test
    fun unknownMissingFieldsStillBlockRun() {
        assertEquals(
            setOf("unknown_field"),
            ParsedProfileFieldPolicy.blockingFields(setOf("kernel_phys_load", "unknown_field")),
        )
    }

    @Test
    fun noMissingFieldsRemainNonBlocking() {
        assertEquals(emptySet<String>(), ParsedProfileFieldPolicy.blockingFields(emptySet()))
    }
}
