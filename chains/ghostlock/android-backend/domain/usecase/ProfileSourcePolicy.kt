package com.ghostlock.app.domain.usecase

/** Ordered sources for a run; saved automatic OTA cache is separate from manual imports. */
internal enum class ProfileSource {
    ExactBuiltin,
    ActiveUser,
    AutomaticCache,
    ManualOta,
    RomV2,
}

internal object ProfileSourcePolicy {
    fun choose(
        exactBuiltinValid: Boolean,
        activeUserValid: Boolean,
        automaticCacheValid: Boolean,
        hasManualOtaUrl: Boolean,
    ): ProfileSource = when {
        exactBuiltinValid -> ProfileSource.ExactBuiltin
        activeUserValid -> ProfileSource.ActiveUser
        automaticCacheValid -> ProfileSource.AutomaticCache
        hasManualOtaUrl -> ProfileSource.ManualOta
        else -> ProfileSource.RomV2
    }
}
