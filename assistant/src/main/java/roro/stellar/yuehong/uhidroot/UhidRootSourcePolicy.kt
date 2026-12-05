package roro.stellar.yuehong.uhidroot

/** Match GhostKey's exact workbench source order; every result is validated before execution. */
internal object UhidRootSourcePolicy {
    enum class Source { BUILTIN, LOCAL_BOOT, MANUAL_OTA, CACHE }

    fun choose(hasBuiltin: Boolean, hasLocalBoot: Boolean, otaUrl: String, hasCache: Boolean): Source? = when {
        hasBuiltin -> Source.BUILTIN
        hasLocalBoot -> Source.LOCAL_BOOT
        otaUrl.isNotBlank() -> Source.MANUAL_OTA
        hasCache -> Source.CACHE
        else -> null
    }
}
