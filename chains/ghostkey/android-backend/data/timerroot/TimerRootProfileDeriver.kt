package com.GhostKey.app.data.timerroot

import com.GhostKey.app.data.ota.BootImageParser

/**
 * Converts the existing GhostKey boot parser result into TimerRoot's native
 * conf format. The conversion is fail-closed: missing BTF/kallsyms/call-site
 * evidence or a patched image produces no runnable profile.
 */
object TimerRootProfileDeriver {
    fun derive(
        info: BootImageParser.ExtractedKernelInfo,
        sourceName: String,
    ): TimerRootProfile? {
        val release = info.release?.trim().takeIf { !it.isNullOrBlank() } ?: return null
        val sites = info.sites ?: return null
        if (sites.patched == true || !sites.symbolsAligned) return null
        val task = info.structOffsets?.taskStruct ?: return null
        val cred = info.structOffsets.cred ?: return null
        val credLayout = info.credLayout ?: return null
        val symbols = info.symbols ?: return null
        val timerSite = sites.timerLink ?: return null
        val taskAlloc = sites.taskAllocLink ?: return null
        val selinuxState = symbols["selinux_state"] ?: return null
        val panicOnWarn = symbols["panic_on_warn"] ?: return null
        val rootUser = symbols["root_user"] ?: return null
        val initUserNs = symbols["init_user_ns"] ?: return null
        val initUcounts = symbols["init_ucounts"] ?: return null
        val initGroups = symbols["init_groups"] ?: return null
        val selinuxBlob = info.tsecExecSid ?: return null
        val kitimerSize = info.structOffsets.kItimerSize ?: return null
        val uidOffset = credLayout.memberOffsets["uid"] ?: cred.uid
        val androidVersion = ANDROID_VERSION.find(release)?.groupValues?.get(1) ?: return null
        val kernelParts = release.split('.')
        val kmi = if (kernelParts.size >= 2) {
            "android$androidVersion-${kernelParts[0]}.${kernelParts[1]}"
        } else {
            return null
        }

        val credSize = credLayout.size
        val credAlloc = (credSize + 0x3fL) and -0x40L
        val text = buildString {
            appendLine("# Generated from boot image: $sourceName")
            appendLine("# TimerRoot backend profile; exact uname -r match required")
            appendLine("release = \"${release.replace("\"", "")}\"")
            appendLine("schema_version = 1")
            appendLine("ksu_kmi = \"$kmi\"")
            appendLine("timer_site = ${hex(timerSite)}")
            appendLine("timer_alloc = ${hex(kitimerSize)}")
            appendLine("cred_req = ${hex(credSize)}")
            appendLine("cred_alloc = ${hex(credAlloc)}")
            appendLine("cred_uid_off = ${hex(uidOffset)}")
            appendLine("selinux_state = ${hex(selinuxState)}")
            appendLine("panic_on_warn = ${hex(panicOnWarn)}")
            appendLine("task_cred_off = ${hex(task.cred)}")
            appendLine("copy_process_low21 = ${hex(taskAlloc and 0x1fffffL)}")
            appendLine("task_alloc_bytes = ${hex(task.size)}")
            appendLine("fullcap = 0x1ffffffffff")
            appendLine("root_user = ${hex(rootUser)}")
            appendLine("init_user_ns = ${hex(initUserNs)}")
            appendLine("init_ucounts = ${hex(initUcounts)}")
            appendLine("init_groups = ${hex(initGroups)}")
            appendLine("selinux_blob_off = ${hex(selinuxBlob)}")
            appendLine("selinux_sid_kernel = 1")
        }
        return TimerRootProfile.parse("boot:$sourceName", text)
            ?.takeIf { it.isNativeUsable() }
    }

    private fun hex(value: Long): String =
        "0x" + java.lang.Long.toUnsignedString(value, 16)

    private val ANDROID_VERSION = Regex("""android(\d+)""")
}
