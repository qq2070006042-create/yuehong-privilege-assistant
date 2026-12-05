package com.GhostKey.app.data.ek

import org.json.JSONObject

/**
 * ExtractKit 内核档案（JSON 数据资产，D6：从上游 Kotlin 转数据，出处见 index.json）。
 *
 * 字段与上游 ExtractKit `ConfigGen.Profile` / `Offsets` / `Measured` 一一对应；
 * 64 位内核地址在 JSON 里是 hex 字符串（避免 JSON number 精度丢失），
 * 解析用 parseUnsignedLong 回绕，与上游 `0x…uL.toLong()` 语义一致。
 *
 * 数据来源（两份独立上游，许可分开记录）：
 *  - extractkit-builtin：github.com/Subtle-profound/ExtractKit（MIT）ConfigGen.BUILTIN_PROFILES
 *  - extractkit99491-server：github.com/Subtle-profound/ExtractKit-99491（GPL-2.0 仓库）ServerProfiles.list
 */
data class EkOffsets(
    val itimerSize: Int,
    val itimerNode: Int,
    val itimerHead: Int,
    val itimerElist: Int,
    val itimerFiring: Int,
    val itimerHandling: Int,
    val taskCred: Int,
    val taskComm: Int,
    val credSize: Int,
    val credUid: Int,
    val credSecurity: Int,
    val credUser: Int,
    val credUserNs: Int,
    val credUcounts: Int,
    val credGroups: Int,
)

/** 默认值与上游 ConfigGen.Measured 完全一致。 */
data class EkMeasured(
    val evCacheAlloc: Int = 269,
    val evCacheFree: Int = 272,
    val evPageFree: Int = 273,
    val evPageAlloc: Int = 275,
    val evPcpuDrain: Int = 277,
    val timerSiteOffset: Int = 0x94,
    val credSiteLow21: Int = 0x38458,
    val credReq: Int = 0xB8,
    val credAlloc: Int = 0xC0,
    val taskAllocLow21: Int = 0x1CB240,
    val taskAllocBytes: Int = 0x12C0,
    val objectsPerSlab: Int = 31,
    val paddingSlabs: Int = 150,
    val ntimers: Int = 4096,
    val victimIdx: Int = 2048,
    val lockers: Int = 3,
    val vmaCount: Long = 50000,
    val selinuxBlobOff: Int = 0x8,
    val selinuxSidKernel: Int = 1,
)

data class EkProfile(
    val name: String,
    val prefix: String,
    val release: String,
    val symbols: Map<String, Long>,
    val offsets: EkOffsets,
    val measured: EkMeasured,
    val timerLink: Long,
    val credLink: Long,
    val models: List<String>,
    val source: String,
    /** offsets-only：缺 do_timer_create 等 text 符号，payload 会降级，不可直接下发。 */
    val offsetsOnly: Boolean,
    /** 需补标定：offsets-only 或缺 cred 锚点；目录匹配一律跳过（PLAN §2）。 */
    val needsCalibration: Boolean,
) {
    companion object {
        fun fromJson(obj: JSONObject): EkProfile {
            val symbols = HashMap<String, Long>()
            val syms = obj.getJSONObject("symbols")
            for (key in syms.keys()) symbols[key] = parseHexLong(syms.getString(key))
            val off = obj.getJSONObject("offsets")
            val offsets = EkOffsets(
                itimerSize = off.getInt("itimerSize"),
                itimerNode = off.getInt("itimerNode"),
                itimerHead = off.getInt("itimerHead"),
                itimerElist = off.getInt("itimerElist"),
                itimerFiring = off.getInt("itimerFiring"),
                itimerHandling = off.getInt("itimerHandling"),
                taskCred = off.getInt("taskCred"),
                taskComm = off.getInt("taskComm"),
                credSize = off.getInt("credSize"),
                credUid = off.getInt("credUid"),
                credSecurity = off.getInt("credSecurity"),
                credUser = off.getInt("credUser"),
                credUserNs = off.getInt("credUserNs"),
                credUcounts = off.getInt("credUcounts"),
                credGroups = off.getInt("credGroups"),
            )
            val meas = obj.optJSONObject("measured") ?: JSONObject()
            val measured = EkMeasured(
                evCacheAlloc = meas.optInt("evCacheAlloc", 269),
                evCacheFree = meas.optInt("evCacheFree", 272),
                evPageFree = meas.optInt("evPageFree", 273),
                evPageAlloc = meas.optInt("evPageAlloc", 275),
                evPcpuDrain = meas.optInt("evPcpuDrain", 277),
                timerSiteOffset = meas.optInt("timerSiteOffset", 0x94),
                credSiteLow21 = meas.optInt("credSiteLow21", 0x38458),
                credReq = meas.optInt("credReq", 0xB8),
                credAlloc = meas.optInt("credAlloc", 0xC0),
                taskAllocLow21 = meas.optInt("taskAllocLow21", 0x1CB240),
                taskAllocBytes = meas.optInt("taskAllocBytes", 0x12C0),
                objectsPerSlab = meas.optInt("objectsPerSlab", 31),
                paddingSlabs = meas.optInt("paddingSlabs", 150),
                ntimers = meas.optInt("ntimers", 4096),
                victimIdx = meas.optInt("victimIdx", 2048),
                lockers = meas.optInt("lockers", 3),
                vmaCount = meas.optLong("vmaCount", 50000),
                selinuxBlobOff = meas.optInt("selinuxBlobOff", 0x8),
                selinuxSidKernel = meas.optInt("selinuxSidKernel", 1),
            )
            val models = ArrayList<String>()
            val arr = obj.optJSONArray("models")
            if (arr != null) for (i in 0 until arr.length()) models.add(arr.getString(i))
            val offsetsOnly = obj.optBoolean("offsetsOnly", false)
            val anchorsMissing = EkConfigGen.ANCHOR_SYMBOLS.any { (symbols[it] ?: 0L) == 0L }
            return EkProfile(
                name = obj.getString("name"),
                prefix = obj.getString("prefix"),
                release = obj.getString("release"),
                symbols = symbols,
                offsets = offsets,
                measured = measured,
                timerLink = parseHexLong(obj.optString("timerLink", "0x0")),
                credLink = parseHexLong(obj.optString("credLink", "0x0")),
                models = models,
                source = obj.optString("source", "unknown"),
                offsetsOnly = offsetsOnly,
                needsCalibration = obj.optBoolean("needsCalibration", false) || offsetsOnly || anchorsMissing,
            )
        }

        /** "0xffffffc0…" → Long（无符号回绕，与上游 ULong.toLong() 一致）。 */
        fun parseHexLong(raw: String): Long {
            val s = raw.trim().removePrefix("0x").removePrefix("0X")
            if (s.isEmpty()) return 0L
            return java.lang.Long.parseUnsignedLong(s, 16)
        }
    }
}
