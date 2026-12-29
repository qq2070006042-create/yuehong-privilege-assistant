package roro.stellar.yuehong.uhidroot

/** Match GhostKey's exact workbench source order; every result is validated before execution. */
internal object UhidRootSourcePolicy {
    enum class Source { BUILTIN, LOCAL_BOOT, MANUAL_OTA, CACHE, UNSUPPORTED }

    fun choose(hasBuiltin: Boolean, hasLocalBoot: Boolean, otaUrl: String, hasCache: Boolean): Source = when {
        hasLocalBoot -> Source.LOCAL_BOOT
        hasBuiltin -> Source.BUILTIN
        otaUrl.isNotBlank() -> Source.MANUAL_OTA
        hasCache -> Source.CACHE
        else -> Source.UNSUPPORTED
    }
}
