package roro.stellar.yuehong.uhidroot

import java.io.File
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class UhidRootImportedProfilesTest {
    @Test
    fun allAapplleProfilesAreIndexedAndPassTheStrictProfileSchema() {
        val root = File("src/main/assets/uhidroot_profiles/aapplle")
        val index = JSONObject(File(root, "index.json").readText())
        val entries = index.getJSONArray("profiles")
        val profiles = root.listFiles()
            .orEmpty()
            .filter { it.isFile && it.extension == "json" && it.name != "index.json" }
        assertEquals(entries.length(), profiles.size)

        val byName = profiles.associateBy { it.name }
        val releases = mutableSetOf<String>()
        for (i in 0 until entries.length()) {
            val item = entries.getJSONObject(i)
            val filename = item.getString("file").substringAfterLast('/')
            val file = byName[filename]
            assertTrue("missing indexed profile $filename", file != null)
            val profileText = file!!.readText()
            val profile = JSONObject(profileText)
            val release = item.getString("release")
            assertEquals(filename, release, profile.getString("release"))
            assertTrue("duplicate release $release", releases.add(release))

            val validation = UhidRootConfigValidator.validateProfile(
                profileText,
                UhidRootRuntime(
                    kernelRelease = release,
                    arch = profile.getString("arch"),
                    pageSize = profile.getInt("page_size"),
                ),
            )
            assertTrue("$filename: ${validation.errors}", validation.ready)
        }
    }
}
