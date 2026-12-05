package roro.stellar.yuehong.uhidroot

import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import roro.stellar.yuehong.uhidroot.calib.Btf
import roro.stellar.yuehong.uhidroot.calib.WacomCalib

class UhidRootPreparationSafetyTest {
    @get:Rule val temp = TemporaryFolder()
    private val runtime = UhidRootRuntime("fixture-A", "fixture-arch", 4096)
    private val profile = """{"test":"inert"}"""
    private fun meta() = JSONObject().put("schema", 2).put("release", runtime.kernelRelease)
        .put("problems", JSONArray()).toString()

    @Test fun legacyLooseFilesAreNeverImported() {
        val root = temp.newFolder()
        val key = MessageDigest.getInstance("SHA-256").digest("fixture-A|fixture-arch|4096".toByteArray())
            .joinToString("") { "%02x".format(it) }
        File(root, "$key.json").writeText(profile)
        File(root, "$key.json.meta.json").writeText(meta())
        assertNull(UhidRootPreparedCache(root).read(runtime))
        assertTrue(File(root, "$key.json").isFile)
    }

    @Test fun incompleteReplacementRevokesPreviousMemoryAndDiskSelections() {
        val root = temp.newFolder()
        val store = UhidRootPreparedCache(root)
        val old = store.begin(runtime)
        store.publish(old, profile, meta())
        assertEquals(profile, UhidRootPreparedCache(root).read(runtime, old))
        val replacement = store.begin(runtime)
        assertNull(store.read(runtime, old))
        assertThrows(IllegalArgumentException::class.java) { store.publish(replacement, profile, null) }
        assertNull(UhidRootPreparedCache(root).read(runtime))
        assertTrue(File(root, "v2").listFiles().orEmpty().none { it.extension == "json" })
        assertThrows(IllegalStateException::class.java) { store.publish(old, profile, meta()) }
    }

    @Test fun supersededTaskCannotReplaceOrReadNewerRecord() {
        val root = temp.newFolder()
        val a = UhidRootPreparedCache(root)
        val b = UhidRootPreparedCache(root)
        val first = a.begin(runtime)
        val second = b.begin(runtime)
        b.publish(second, profile, meta())
        assertThrows(IllegalStateException::class.java) { a.publish(first, "stale", meta()) }
        assertNull(a.read(runtime, first))
        assertEquals(profile, b.read(runtime, second))
    }

    @Test fun recordWithoutItsOwnValidMetadataIsNotReadable() {
        val root = temp.newFolder()
        val store = UhidRootPreparedCache(root)
        store.publish(store.begin(runtime), profile, meta())
        val published = File(root, "v2").listFiles()!!.single()
        val valid = published.readText()
        val cases = listOf(
            JSONObject(valid).apply { remove("metadata") },
            JSONObject(valid).put("version", 1),
            JSONObject(valid).put("version", 2.5),
            JSONObject(valid).put("id", JSONObject.NULL),
            JSONObject(valid).put("metadata", JSONObject(meta()).put("schema", 1)),
            JSONObject(valid).put("metadata", JSONObject(meta()).put("schema", "2")),
            JSONObject(valid).put("metadata", JSONObject(meta()).put("release", "other")),
            JSONObject(valid).put("metadata", JSONObject(meta()).put("problems", JSONArray().put("missing"))),
        )
        cases.forEach {
            published.writeText(it.toString())
            assertThrows(Exception::class.java) { UhidRootPreparedCache(root).read(runtime) }
        }
    }

    @Test fun failedAtomicMoveNeverPublishesHalfARecord() {
        val root = temp.newFolder()
        val store = UhidRootPreparedCache(root)
        store.publish(store.begin(runtime), profile, meta())
        val target = File(root, "v2").listFiles()!!.single()
        val attempt = store.begin(runtime)
        // A nonempty directory at the destination makes the real final move fail on Windows and Linux.
        assertTrue(target.mkdir())
        File(target, "block").writeText("fixture")
        assertThrows(java.io.IOException::class.java) { store.publish(attempt, profile, meta()) }
        assertFalse(target.isFile)
        assertNull(UhidRootPreparedCache(root).read(runtime))
        assertTrue(target.parentFile!!.listFiles()!!.none { it.extension == "tmp" })
    }

    @Test fun partialMetadataRejectsUnconfirmedFieldsEvenWhenReleaseTextMatches() {
        // A non-null type table containing only one unrelated, synthetic integer type. No boot/payload.
        val names = "\u0000fixture\u0000".toByteArray()
        val data = ByteBuffer.allocate(24 + 16 + names.size).order(ByteOrder.LITTLE_ENDIAN).apply {
            putShort(0xeb9f.toShort()); put(1); put(0); putInt(24)
            putInt(0); putInt(16); putInt(16); putInt(names.size)
            putInt(1); putInt(1 shl 24); putInt(4); putInt(32); put(names)
        }.array()
        val partial = Btf.parse(data)
        for ((target, relation) in listOf("fixture-A" to "same release", "fixture-B" to "different release")) {
            val outcome = WacomCalib.build(
                template = """{"release":"fixture-A"}""", release = target, pageSize = 4096,
                image = byteArrayOf(), relativeBase = 0, symbols = emptyMap(), btf = partial, udpSpray = false,
            )
            assertFalse(outcome.ok)
            assertTrue(outcome.problems.any { "refusing unconfirmed template field" in it && relation in it })
        }
    }
}
