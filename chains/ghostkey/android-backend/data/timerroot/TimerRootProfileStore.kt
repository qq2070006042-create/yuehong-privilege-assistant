package com.GhostKey.app.data.timerroot

import android.content.Context
import java.io.File

/** User-derived TimerRoot conf files, kept separate from the bundled catalog. */
class TimerRootProfileStore(context: Context) {
    private val dir = File(context.filesDir, "timerroot_profiles")

    fun save(profile: TimerRootProfile): File {
        require(profile.isNativeUsable()) { "incomplete TimerRoot profile: ${profile.release}" }
        dir.mkdirs()
        val target = File(dir, "${sanitize(profile.release)}.conf")
        target.writeText(profile.text, Charsets.UTF_8)
        return target
    }

    fun list(): List<TimerRootProfile> =
        dir.listFiles { file -> file.isFile && file.name.endsWith(".conf") }
            .orEmpty()
            .sortedBy { it.name }
            .mapNotNull { file ->
                runCatching {
                    TimerRootProfile.parse("user:${file.name}", file.readText(Charsets.UTF_8))
                }.getOrNull()?.takeIf { it.isNativeUsable() }
            }

    private fun sanitize(value: String): String =
        value.replace(Regex("[^A-Za-z0-9._-]"), "_")
}
