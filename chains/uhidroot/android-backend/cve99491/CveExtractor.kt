package com.kernelelevate.main.cve99491

/**
 * JNI bridge kept under the upstream class name because the extractor's
 * exported JNI symbol uses this exact package/class signature.
 */
internal object CveExtractor {
    init {
        System.loadLibrary("cve99491_extract")
    }

    fun extract(
        bootPath: String,
        vendorBootPath: String?,
        modulePaths: List<String>,
    ): Pair<String?, String?> {
        val raw = extractProfileNative(
            bootPath,
            vendorBootPath.orEmpty(),
            modulePaths.joinToString("\n"),
        ) ?: return null to "extractor returned no output"
        if (raw.startsWith("error:")) return null to raw.removePrefix("error:").trim()
        return raw to null
    }

    private external fun extractProfileNative(
        bootPath: String,
        vendorBootPath: String,
        modulePaths: String,
    ): String?
}
