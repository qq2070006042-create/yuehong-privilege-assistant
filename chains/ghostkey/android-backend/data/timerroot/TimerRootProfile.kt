package com.GhostKey.app.data.timerroot

private fun String.timerRootUnsignedLongOrNull(): Long? =
    runCatching {
        val value = trim()
        if (value.startsWith("0x", ignoreCase = true)) {
            value.substring(2).toULong(16).toLong()
        } else {
            value.toLong()
        }
    }.getOrNull()

/**
 * TimerRoot's conf-driven profile.
 *
 * The native backend consumes the original HOCON-like text directly. We keep
 * the parsed key/value view only for exact-release matching and completeness
 * checks; the original text is retained byte-for-byte for staging.
 */
data class TimerRootProfile(
    val release: String,
    val source: String,
    val text: String,
    val fields: Map<String, String>,
) {
    fun isComplete(): Boolean = REQUIRED_KEYS.all { key ->
        fields[key].orEmpty().isNotBlank()
    }

    fun isNativeUsable(): Boolean =
        isComplete() &&
            fields["schema_version"] == "1" &&
            fields["timer_alloc"].orEmpty().timerRootUnsignedLongOrNull() != null &&
            fields["selinux_state"].orEmpty().timerRootUnsignedLongOrNull() != null &&
            fields["task_cred_off"].orEmpty().timerRootUnsignedLongOrNull() != null &&
            fields["copy_process_low21"].orEmpty().timerRootUnsignedLongOrNull() != null &&
            fields["task_alloc_bytes"].orEmpty().timerRootUnsignedLongOrNull() != null &&
            fields["ksu_kmi"].orEmpty().isNotBlank()

    companion object {
        /**
         * Fields required by the conf-driven TimerRoot backend. `timer_site`
         * and `panic_on_warn` are included so imported profiles do not silently
         * fall back to the less deterministic calibration path.
         */
        val REQUIRED_KEYS = listOf(
            "release",
            "schema_version",
            "ksu_kmi",
            "timer_site",
            "timer_alloc",
            "cred_req",
            "cred_alloc",
            "cred_uid_off",
            "selinux_state",
            "panic_on_warn",
            "task_cred_off",
            "copy_process_low21",
            "task_alloc_bytes",
            "fullcap",
            "root_user",
            "init_user_ns",
            "init_ucounts",
            "init_groups",
            "selinux_blob_off",
            "selinux_sid_kernel",
        )

        fun parse(source: String, text: String): TimerRootProfile? {
            val fields = linkedMapOf<String, String>()
            text.lineSequence().forEach { raw ->
                val line = raw.substringBefore('#').substringBefore("//").trim()
                if (line.isBlank()) return@forEach
                val match = LINE.matchEntire(line) ?: return@forEach
                val key = match.groupValues[1]
                val value = match.groupValues[2].ifBlank { match.groupValues[3] }
                fields[key] = value
            }
            val release = fields["release"].orEmpty().trim()
            if (release.isBlank()) return null
            return TimerRootProfile(
                release = release,
                source = source,
                text = if (text.endsWith('\n')) text else "$text\n",
                fields = fields,
            )
        }

        private val LINE = Regex(
            """^\s*([A-Za-z0-9_]+)\s*=\s*(?:"([^"]*)"|([^\s]+))\s*$""",
        )

    }
}
