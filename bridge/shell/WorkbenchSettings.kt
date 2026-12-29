package roro.stellar.yuehong.shell

import android.content.Context
import android.os.Build
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue

/**
 * Global workbench safety settings shared by every privilege mode.
 * The two post-root switches default by brand: auto-on for OPPO / OnePlus /
 * realme, auto-off for every other brand; an explicit user choice persists
 * and wins over the default. The module-disabling rescue mode is off everywhere.
 */
class WorkbenchSettings(context: Context) {
    private val prefs = context.applicationContext
        .getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
    private val brandDefault = WorkbenchSafetyActions.oplusAutoOn(Build.BRAND, Build.MANUFACTURER)

    var disableSecurityAlerts by mutableStateOf(prefs.getBoolean(KEY_DISABLE_SECURITY_ALERTS, brandDefault))
        private set
    var unloadKernelGuard by mutableStateOf(prefs.getBoolean(KEY_UNLOAD_KERNEL_GUARD, brandDefault))
        private set
    var safeModeModules by mutableStateOf(prefs.getBoolean(KEY_SAFE_MODE_MODULES, false))
        private set

    @JvmName("updateDisableSecurityAlerts")
    fun setDisableSecurityAlerts(value: Boolean) {
        prefs.edit().putBoolean(KEY_DISABLE_SECURITY_ALERTS, value).apply()
        disableSecurityAlerts = value
    }

    @JvmName("updateUnloadKernelGuard")
    fun setUnloadKernelGuard(value: Boolean) {
        prefs.edit().putBoolean(KEY_UNLOAD_KERNEL_GUARD, value).apply()
        unloadKernelGuard = value
    }

    @JvmName("updateSafeModeModules")
    fun setSafeModeModules(value: Boolean) {
        prefs.edit().putBoolean(KEY_SAFE_MODE_MODULES, value).apply()
        safeModeModules = value
    }

    fun snapshot(): Snapshot = Snapshot(disableSecurityAlerts, unloadKernelGuard, safeModeModules)

    data class Snapshot(
        val disableSecurityAlerts: Boolean = true,
        val unloadKernelGuard: Boolean = true,
        val safeModeModules: Boolean = false,
    )

    companion object {
        const val PREFS_NAME = "workbench_settings"
        const val KEY_DISABLE_SECURITY_ALERTS = "disable_security_alerts"
        const val KEY_UNLOAD_KERNEL_GUARD = "unload_kernel_guard"
        const val KEY_SAFE_MODE_MODULES = "safe_mode_modules"

        /** Fresh read for runners/services that do not hold the Compose instance. */
        @JvmStatic
        fun snapshot(context: Context): Snapshot {
            val prefs = context.applicationContext
                .getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            val brandDefault = WorkbenchSafetyActions.oplusAutoOn(Build.BRAND, Build.MANUFACTURER)
            return Snapshot(
                disableSecurityAlerts = prefs.getBoolean(KEY_DISABLE_SECURITY_ALERTS, brandDefault),
                unloadKernelGuard = prefs.getBoolean(KEY_UNLOAD_KERNEL_GUARD, brandDefault),
                safeModeModules = prefs.getBoolean(KEY_SAFE_MODE_MODULES, false),
            )
        }
    }
}
