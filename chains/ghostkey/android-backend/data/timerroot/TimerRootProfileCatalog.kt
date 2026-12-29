package com.GhostKey.app.data.timerroot

import android.content.Context

/** Exact-release catalog for the independent TimerRoot backend. */
class TimerRootProfileCatalog(context: Context) {
    private val assets = context.assets
    private val userStore = TimerRootProfileStore(context)

    private val profiles: List<TimerRootProfile> by lazy {
        val bundled = assets.list(DIR).orEmpty()
            .filter { it.endsWith(".conf") }
            .sorted()
            .mapNotNull { name ->
                runCatching {
                    val text = assets.open("$DIR/$name").bufferedReader(Charsets.UTF_8).use { it.readText() }
                    TimerRootProfile.parse(name, text)
                }.getOrNull()
            }
        (userStore.list() + bundled)
            .distinctBy { it.release }
    }

    fun all(): List<TimerRootProfile> = profiles

    fun usable(): List<TimerRootProfile> = profiles.filter { it.isNativeUsable() }

    fun match(release: String): TimerRootProfile? =
        usable().firstOrNull { it.release == release }

    companion object {
        /** Library assets are namespaced by :ghostkey-app/build.gradle. */
        const val DIR = "ghostkey/timerroot_profiles"
    }
}
