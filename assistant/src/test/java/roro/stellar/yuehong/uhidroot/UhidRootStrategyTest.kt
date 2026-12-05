package roro.stellar.yuehong.uhidroot

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertNotNull
import org.junit.Test

class UhidRootStrategyTest {
    @Test
    fun automaticSelectionRequiresExactUpstreamKernelBuilds() {
        assertEquals(
            UhidRootStrategy.YUNNIJIAN_61821,
            UhidRootStrategy.forRuntime("6.18.21-android17-5-g7fcbffcad3e1-ab16353812-4k"),
        )
        assertEquals(
            UhidRootStrategy.YUNNIJIAN_61821,
            UhidRootStrategy.forRuntime("6.18.21-android17-5-g5489049a8442-ab16881216-4k"),
        )
        assertEquals(
            UhidRootStrategy.YUNNIJIAN_61258,
            UhidRootStrategy.forRuntime("6.12.58-android16-6-gdf8d34cadbf7-abogki584560711-4k"),
        )
        assertEquals(
            UhidRootStrategy.REALCRED,
            UhidRootStrategy.forRuntime("6.18.21-android17-unverified-build"),
        )
    }

    @Test
    fun pragueRequiresItsExactKernelAndSupportedDeviceCode() {
        val release = "6.12.69-android16-6-g586bfab1b9c5-abogki536749445-4k"
        assertEquals(UhidRootStrategy.PRAGUE_K90_MAX_KPAD2, UhidRootStrategy.forRuntime(release, "prague"))
        assertEquals(UhidRootStrategy.PRAGUE_K90_MAX_KPAD2, UhidRootStrategy.forRuntime(release, "YILI"))
        assertEquals(UhidRootStrategy.REALCRED, UhidRootStrategy.forRuntime(release, "unknown"))
        assertNotNull(
            UhidRootStrategy.compatibilityError(
                UhidRootStrategy.PRAGUE_K90_MAX_KPAD2,
                release,
                "unknown",
            ),
        )
        assertNotNull(
            UhidRootStrategy.compatibilityError(
                UhidRootStrategy.PRAGUE_K90_MAX_KPAD2,
                "6.12.69-custom",
                "prague",
            ),
        )
        assertNull(
            UhidRootStrategy.compatibilityError(
                UhidRootStrategy.PRAGUE_K90_MAX_KPAD2,
                release,
                "prague",
            ),
        )
    }

    @Test
    fun independentYunnijianStrategiesRejectNearbyVersions() {
        assertFalse(
            UhidRootStrategy.compatibilityError(
                UhidRootStrategy.YUNNIJIAN_61821,
                "6.18.21-android17-5-unverified",
                "",
            ).isNullOrBlank(),
        )
        assertFalse(
            UhidRootStrategy.compatibilityError(
                UhidRootStrategy.YUNNIJIAN_61258,
                "6.12.58-android16-6-nearby",
                "",
            ).isNullOrBlank(),
        )
    }
}
