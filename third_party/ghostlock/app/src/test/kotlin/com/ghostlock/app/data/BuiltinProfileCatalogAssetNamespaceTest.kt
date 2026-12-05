package com.ghostlock.app.data

import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

@RunWith(RobolectricTestRunner::class)
class BuiltinProfileCatalogAssetNamespaceTest {
    @Test
    fun exactGhostlockProfileLoadsFromNamespacedCatalogue() {
        val release = "6.1.138-android14-11-g6ab8c9a86a33-ab14396278"
        val catalog = BuiltinProfileCatalog(RuntimeEnvironment.getApplication())

        assertTrue("GhostLock HOCON catalogue did not load $release", release in catalog.unames)
        val newRelease = "6.1.138-android14-11-g7b9e94e37cfa-mi"
        assertTrue("New upstream profile was not loaded: $newRelease", newRelease in catalog.unames)
    }
}
