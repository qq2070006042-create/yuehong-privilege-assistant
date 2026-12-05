package roro.stellar.yuehong.uhidroot

import org.json.JSONObject
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class UhidRootConfigValidatorTest {
    private fun validProfile(): JSONObject = JSONObject().apply {
        UhidRootConfigValidator.requiredNumericFields.forEach { put(it, 1) }
        put("format", 1)
        put("verified", 1)
        put("page_size", 4096)
        put("cve", "CVE-2026-99491")
        put("release", "6.18.21-test")
        put("arch", "aarch64")
        put("label", "test")
        put("selinux_shell_domain", "u:r:shell:s0")
    }

    @Test
    fun exactRuntimeAndManagerPassPreflight() {
        val result = UhidRootConfigValidator.validate(
            validProfile().put("release", "6.18.21-test").toString(),
            UhidRootRuntime("6.18.21-test", "arm64", 4096),
            "me.weishu.kernelsu",
            "/data/app/me.weishu.kernelsu/lib/arm64/libksud.so",
        )
        assertTrue(result.ready)
        assertTrue(result.errors.isEmpty())
    }

    @Test
    fun releaseMismatchIsRejected() {
        val result = UhidRootConfigValidator.validate(
            validProfile().toString(),
            UhidRootRuntime("6.18.22-test", "arm64", 4096),
            "me.weishu.kernelsu",
            "/data/app/me.weishu.kernelsu/lib/arm64/libksud.so",
        )
        assertFalse(result.ready)
        assertTrue(result.errors.any { it.contains("release") })
    }

    @Test
    fun importedManagerFieldsAreNotTrusted() {
        val result = UhidRootConfigValidator.validate(
            validProfile()
                .put("release", "6.18.21-test")
                .put("ksu_manager", "attacker.example")
                .toString(),
            UhidRootRuntime("6.18.21-test", "arm64", 4096),
            "me.weishu.kernelsu",
            "/data/app/me.weishu.kernelsu/lib/arm64/libksud.so",
        )
        assertTrue(result.ready)
        assertTrue(result.warnings.any { it.contains("ksu_manager") })
    }
    @Test
    fun candidateMetadataDoesNotPreventPreparation() {
        val json = validProfile().put("verified", 0).toString()
        val runtime = UhidRootRuntime("6.18.21-test", "arm64", 4096)
        val prepared = UhidRootConfigValidator.validateProfile(json, runtime)
        assertTrue(prepared.ready)
        assertFalse(prepared.verified)
        assertTrue(prepared.warnings.any { it.contains("真机") })
    }

    @Test
    fun invalidVerifiedFlagIsStillRejected() {
        val result = UhidRootConfigValidator.validateProfile(
            validProfile().put("verified", 2).toString(),
            UhidRootRuntime("6.18.21-test", "arm64", 4096),
        )
        assertFalse(result.ready)
    }

    @Test
    fun managerDiscoveryDoesNotPoisonProfilePreparation() {
        val text = validProfile().toString()
        val runtime = UhidRootRuntime("6.18.21-test", "arm64", 4096)
        assertTrue(UhidRootConfigValidator.validateProfile(text, runtime).ready)
        assertFalse(UhidRootConfigValidator.validate(text, runtime, "", "").ready)
        assertTrue(UhidRootConfigValidator.validate(text, runtime, "me.weishu.kernelsu", "/data/app/libksud.so").ready)
    }

    @Test
    fun wrongPageSizeAndEmptyRuntimeRemainRejected() {
        assertFalse(UhidRootConfigValidator.validateProfile(validProfile().toString(), UhidRootRuntime("6.18.21-test", "arm64", 16384)).ready)
        assertFalse(UhidRootConfigValidator.validateProfile(validProfile().toString(), UhidRootRuntime("", "arm64", 4096)).ready)
    }
    @Test
    fun unsignedKernelAddressesAreAcceptedWithoutChangingTheirBits() {
        val text = validProfile().put("sym_init_cred", "0xffffffc080c40e68").toString()
        val result = UhidRootConfigValidator.validateProfile(text, UhidRootRuntime("6.18.21-test", "arm64", 4096))
        assertTrue(result.errors.toString(), result.ready)
    }

    @Test
    fun malformedHexAddressIsRejected() {
        val text = validProfile().put("sym_init_cred", "0xnot-a-number").toString()
        assertFalse(UhidRootConfigValidator.validateProfile(text, UhidRootRuntime("6.18.21-test", "arm64", 4096)).ready)
    }
}
