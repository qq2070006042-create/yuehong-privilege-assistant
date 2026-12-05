package com.GhostKey.app

import com.GhostKey.app.data.ek.EkProfile
import com.GhostKey.app.data.ek.EkProfileCatalog
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** 档案 JSON 解析 + 目录匹配（kernelKey 精确 / prefix 回退 / needsCalibration 跳过）。 */
class EkProfileCatalogTest {

    private fun profileJson(
        name: String,
        prefix: String,
        release: String,
        needsCalibration: Boolean = false,
        offsetsOnly: Boolean = false,
        withTimer: Boolean = true,
    ): String {
        val symbols = JSONObject()
        if (withTimer) symbols.put("do_timer_create", "0xffffffc0803afc58")
        symbols.put("selinux_state", "0xffffffc0823ba418")
        symbols.put("root_user", "0xffffffc08218f228")
        symbols.put("init_user_ns", "0xffffffc08218ef98")
        symbols.put("init_groups", "0xffffffc082190788")
        val offsets = JSONObject()
        for (k in listOf(
            "itimerSize", "itimerNode", "itimerHead", "itimerElist", "itimerFiring", "itimerHandling",
            "taskCred", "taskComm", "credSize", "credUid", "credSecurity", "credUser", "credUserNs",
            "credUcounts", "credGroups",
        )) offsets.put(k, 0)
        return JSONObject()
            .put("name", name).put("prefix", prefix).put("release", release)
            .put("symbols", symbols).put("offsets", offsets)
            .put("measured", JSONObject()).put("models", JSONArray())
            .put("source", "extractkit-builtin")
            .put("offsetsOnly", offsetsOnly).put("needsCalibration", needsCalibration)
            .toString()
    }

    private fun catalogOf(vararg entries: Triple<String, String, String>): EkProfileCatalog {
        // entries: (file, release, json)
        val arr = JSONArray()
        val files = HashMap<String, String>()
        for ((file, release, json) in entries) {
            val o = JSONObject(json)
            arr.put(
                JSONObject().put("file", file).put("release", release)
                    .put("prefix", o.getString("prefix"))
                    .put("needsCalibration", o.optBoolean("needsCalibration", false))
                    .put("offsetsOnly", o.optBoolean("offsetsOnly", false)),
            )
            files["ghostkey/kernel_profiles_ek/$file"] = json
        }
        files["ghostkey/kernel_profiles_ek/index.json"] = JSONObject().put("profiles", arr).toString()
        return EkProfileCatalog { path -> files[path] }
    }

    @Test
    fun fromJsonParsesHexWithUnsignedWrap() {
        val p = EkProfile.fromJson(
            JSONObject(profileJson("t", "6.6.118-android15-8-g554929766a0d", "6.6.118-android15-8-g554929766a0d")),
        )
        assertEquals(0xFFFFFFC0803AFC58uL.toLong(), p.symbols["do_timer_create"])
        assertTrue(p.symbols["do_timer_create"]!! < 0) // 无符号回绕成负 Long
        assertFalse(p.needsCalibration)
    }

    @Test
    fun matchByExactKernelKey() {
        val cat = catalogOf(
            Triple(
                "ek-0001.json", "6.6.118-android15-8-g554929766a0d",
                profileJson("a", "6.6.118-android15-8-g554929766a0d", "6.6.118-android15-8-g554929766a0d"),
            ),
        )
        val hit = cat.match("6.6.118-android15-8-g554929766a0d-abogki544555896-4k")
        assertEquals("a", hit?.name)
    }

    @Test
    fun matchByPrefixFallback() {
        val cat = catalogOf(
            Triple(
                "ek-0001.json", "5.10.252-android12-9-g839eb53a56c3",
                profileJson("b", "5.10.252-android12-9-g839eb53a56c3", "5.10.252-android12-9-g839eb53a56c3"),
            ),
        )
        // 真机 release 带 -ab11991821 之类后缀，kernelKey 仍能精确；这里验证 prefix 路径
        val hit = cat.match("5.10.252-android12-9-g839eb53a56c3-extra")
        assertEquals("b", hit?.name)
    }

    @Test
    fun needsCalibrationSkipped() {
        val cat = catalogOf(
            Triple(
                "ek-0001.json", "6.12.58-android16-6-g42fcf008ff5c",
                profileJson(
                    "offsets-only", "6.12.58-android16-6-g42fcf008ff5c",
                    "6.12.58-android16-6-g42fcf008ff5c", needsCalibration = true, offsetsOnly = true, withTimer = false,
                ),
            ),
        )
        assertNull(cat.match("6.12.58-android16-6-g42fcf008ff5c-abogki504518581-4k"))
        assertTrue(cat.knownReleases().isEmpty())
    }

    @Test
    fun noMatchReturnsNull() {
        val cat = catalogOf(
            Triple(
                "ek-0001.json", "6.6.118-android15-8-g554929766a0d",
                profileJson("a", "6.6.118-android15-8-g554929766a0d", "6.6.118-android15-8-g554929766a0d"),
            ),
        )
        assertNull(cat.match("6.1.157-android14-11-g19a495a97bff"))
        assertNull(cat.match(""))
    }

    @Test
    fun differentBuildSameVersionNotConfused() {
        val cat = catalogOf(
            Triple(
                "ek-0001.json", "6.1.157-android14-11-g19a495a97bff",
                profileJson("a", "6.1.157-android14-11-g19a495a97bff", "6.1.157-android14-11-g19a495a97bff"),
            ),
        )
        // 同版本不同 build（ghash 不同）不得命中
        assertNull(cat.match("6.1.157-android14-11-g7db56fb8f741"))
    }
}
