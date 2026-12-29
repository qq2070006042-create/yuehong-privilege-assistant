package com.ghostlock.app.domain.usecase

/** Fields the upstream Native profile/runtime intentionally permits it to derive. */
internal object ParsedProfileFieldPolicy {
    private val nativeRuntimeDerivedFields = setOf("kernel_phys_load")

    fun blockingFields(missing: Set<String>): Set<String> = missing - nativeRuntimeDerivedFields
}
