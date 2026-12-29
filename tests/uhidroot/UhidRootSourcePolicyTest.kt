package roro.stellar.yuehong.uhidroot

import org.junit.Assert.assertEquals
import org.junit.Test

class UhidRootSourcePolicyTest {
    @Test fun noProfileIsUnsupportedWithoutExternalResolver() {
        assertEquals(UhidRootSourcePolicy.Source.UNSUPPORTED, UhidRootSourcePolicy.choose(false, false, "", false))
    }
    @Test fun exactBuiltinWinsLikeGhostKey() {
        assertEquals(UhidRootSourcePolicy.Source.BUILTIN, UhidRootSourcePolicy.choose(true, true, "https://example.test/ota.zip", true))
    }
    @Test fun parsedBootWinsWithoutBuiltin() {
        assertEquals(UhidRootSourcePolicy.Source.LOCAL_BOOT, UhidRootSourcePolicy.choose(false, true, "https://example.test/ota.zip", true))
    }
    @Test fun manualLinkWinsOverImportedCache() {
        assertEquals(UhidRootSourcePolicy.Source.MANUAL_OTA, UhidRootSourcePolicy.choose(false, false, "https://example.test/ota.zip", true))
    }
    @Test fun cacheUsedOnlyWithoutEarlierSource() {
        assertEquals(UhidRootSourcePolicy.Source.CACHE, UhidRootSourcePolicy.choose(false, false, " ", true))
    }
}
