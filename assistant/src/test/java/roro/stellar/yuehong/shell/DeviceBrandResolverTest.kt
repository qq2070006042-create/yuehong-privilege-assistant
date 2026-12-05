package roro.stellar.yuehong.shell

import org.junit.Assert.*
import org.junit.Test

class DeviceBrandResolverTest {
    @Test fun aliasesCoverBrandsAndPreserveSubBrands() {
        val cases = mapOf(
            "ONEPLUS" to "OnePlus", "一加" to "OnePlus", " VIVO " to "vivo", "IQOO" to "iQOO",
            "xiaomi" to "Xiaomi", "红米" to "Redmi", "POCO" to "POCO", "三星" to "Samsung",
            "HONOR" to "HONOR", "华为" to "HUAWEI", "真我" to "realme", "OPPO" to "OPPO",
            "LGE" to "LG", "red magic" to "REDMAGIC", "Acme Devices" to "Acme Devices",
        )
        for ((input, expected) in cases) assertEquals(input, expected, DeviceBrandResolver.canonicalName(input))
        assertNotEquals(DeviceBrandResolver.canonicalName("iqoo"), DeviceBrandResolver.canonicalName("vivo"))
        assertNotEquals(DeviceBrandResolver.canonicalName("oneplus"), DeviceBrandResolver.canonicalName("oppo"))
    }

    @Test fun explicitBrandIsNotOverwrittenByParentManufacturerOrHookedBuild() {
        val result = DeviceBrandResolver.resolve(mapOf("ro.product.brand" to "ONEPLUS", "ro.product.manufacturer" to "OPPO"),
            modelName = "PJZ110", fallbackBrand = "Google", fallbackManufacturer = "Google")
        assertTrue(result.reliable)
        assertEquals("OnePlus", result.brandName)
    }

    @Test fun explicitSubBrandModelRefinesParentBrand() {
        for ((parent, model, expected) in listOf(Triple("vivo", "iQOO 13", "iQOO"), Triple("xiaomi", "Redmi K80", "Redmi"),
            Triple("OPPO", "OnePlus 13", "OnePlus"))) {
            val result = DeviceBrandResolver.resolve(mapOf("ro.product.brand" to parent), model)
            assertTrue(result.reason, result.reliable)
            assertEquals(expected, result.brandName)
        }
    }

    @Test fun hardwareAndMarketingEvidenceCanCorrectGenericSpoof() {
        val result = DeviceBrandResolver.resolve(mapOf("ro.product.brand" to "Google", "ro.product.vendor.brand" to "OnePlus",
            "ro.product.odm.brand" to "ONEPLUS", "ro.product.marketname" to "OnePlus 13"), "PJZ110")
        assertTrue(result.reason, result.reliable)
        assertEquals("OnePlus", result.brandName)
    }

    @Test fun conflictingBrandsWithoutCorroborationAreNotGuessed() {
        val result = DeviceBrandResolver.resolve(mapOf("ro.product.brand" to "Google", "ro.product.vendor.brand" to "OnePlus"), "PJZ110")
        assertFalse(result.reliable)
        assertFalse(DeviceBrandResolver.resolve(mapOf("ro.product.brand" to "OnePlus"), "Samsung S25").reliable)
    }

    @Test fun nativeBrandCorroboratedByManufacturerCanCorrectSystemBrand() {
        val result = DeviceBrandResolver.resolve(mapOf("ro.product.brand" to "Google", "ro.product.vendor.brand" to "vivo",
            "ro.product.manufacturer" to "vivo"), "V2429A")
        assertTrue(result.reason, result.reliable)
        assertEquals("vivo", result.brandName)
    }

    @Test fun unrelatedSiblingsAreNotMergedByCorporateFamily() {
        assertFalse(DeviceBrandResolver.resolve(mapOf("ro.product.brand" to "OnePlus", "ro.product.vendor.brand" to "realme"), "RMX5000").reliable)
        assertFalse(DeviceBrandResolver.resolve(mapOf("ro.product.manufacturer" to "OPPO")).reliable)
    }

    @Test fun invalidAndPartialValuesDoNotTurnIntoBrands() {
        for (value in listOf("", "unknown", " N/A ", "null", "android", "oplus", "bad\nbrand", "x".repeat(129))) {
            assertEquals("", DeviceBrandResolver.clean(value))
        }
        assertFalse(DeviceBrandResolver.resolve(emptyMap()).reliable)
        assertFalse(DeviceBrandResolver.resolve(emptyMap(), fallbackBrand = "Google").reliable)
        // Not substring matching: "honorable" and "lgphone" aren't brand evidence.
        assertFalse(DeviceBrandResolver.resolve(emptyMap(), "honorable phone").reliable)
    }

    @Test fun unknownBrandsRemainUsableWithoutWhitelistRegistration() {
        val result = DeviceBrandResolver.resolve(mapOf("ro.product.brand" to "Acme Devices", "ro.product.vendor.brand" to "ACME DEVICES"))
        assertTrue(result.reliable)
        assertEquals("Acme Devices", result.brandName)
    }

    @Test fun wiredResolutionDoesNotRequireControllerBuild() {
        val result = DeviceBrandResolver.resolve(mapOf("ro.product.brand" to "iqoo", "ro.product.manufacturer" to "vivo"), "iQOO 13")
        assertTrue(result.reliable)
        assertEquals("iQOO", result.brandName)
    }
}
