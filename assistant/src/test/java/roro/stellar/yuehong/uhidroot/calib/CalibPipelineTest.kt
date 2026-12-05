package roro.stellar.yuehong.uhidroot.calib

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder

class CalibPipelineTest {

    private fun le32(value: Int): ByteArray = byteArrayOf(
        (value and 0xFF).toByte(),
        ((value ushr 8) and 0xFF).toByte(),
        ((value ushr 16) and 0xFF).toByte(),
        ((value ushr 24) and 0xFF).toByte(),
    )

    private fun literalBlock(text: String): ByteArray {
        val body = text.toByteArray()
        require(body.size < 15)
        return byteArrayOf((body.size shl 4).toByte()) + body
    }

    @Test
    fun `bare arm64 image uses the real file length`() {
        val head = ByteArray(4096)
        head[0x38] = 'A'.code.toByte()
        head[0x39] = 'R'.code.toByte()
        head[0x3A] = 'M'.code.toByte()
        head[0x3B] = 0x64
        val info = BootImage.parseHeader(head, 8L * 1024 * 1024)
        assertNotNull(info)
        assertEquals(-1, info!!.headerVersion)
        assertEquals(8 * 1024 * 1024, info.kernelSize)
        assertEquals(0L, info.kernelOffset)
    }

    @Test
    fun `init_boot header keeps zero kernel size for the friendly error`() {
        val head = ByteArray(4096)
        "ANDROID!".toByteArray().copyInto(head, 0)
        ByteBuffer.wrap(head).order(ByteOrder.LITTLE_ENDIAN).putInt(8, 0)
        ByteBuffer.wrap(head).order(ByteOrder.LITTLE_ENDIAN).putInt(40, 4)
        val info = BootImage.parseHeader(head, 4096)
        assertNotNull(info)
        assertEquals(0, info!!.kernelSize)
        assertEquals(4096L, info.kernelOffset)
    }

    @Test
    fun `boot v3 header points at page 4096`() {
        val head = ByteArray(4096)
        "ANDROID!".toByteArray().copyInto(head, 0)
        ByteBuffer.wrap(head).order(ByteOrder.LITTLE_ENDIAN).putInt(8, 1234)
        ByteBuffer.wrap(head).order(ByteOrder.LITTLE_ENDIAN).putInt(40, 3)
        val info = BootImage.parseHeader(head, 200_000)
        assertEquals(1234, info!!.kernelSize)
        assertEquals(4096L, info.kernelOffset)
    }

    @Test
    fun `container sniffing distinguishes gzip zip and zstd`() {
        assertEquals("gzip", BootImage.containerOf(byteArrayOf(0x1F, 0x8B.toByte(), 0x08, 0, 0, 0)))
        assertEquals("zip", BootImage.containerOf(byteArrayOf(0x50, 0x4B, 0x03, 0x04, 0, 0)))
        assertEquals("zstd", BootImage.containerOf(byteArrayOf(0x28, 0xB5.toByte(), 0x2F, 0xFD.toByte(), 0, 0)))
    }

    @Test
    fun `lz4 legacy block decodes literals`() {
        val block = literalBlock("abc")
        val raw = byteArrayOf(0x02, 0x21, 0x4C, 0x18) + le32(block.size) + block + le32(0)
        assertEquals("abc", String(Lz4.legacy(raw)))
    }

    @Test
    fun `lz4 frame skips block checksums`() {
        val a = literalBlock("abc")
        val b = literalBlock("def")
        val raw = byteArrayOf(0x04, 0x22, 0x4D, 0x18, 0x70, 0x40, 0x00) +
            le32(a.size) + a + ByteArray(4) +
            le32(b.size) + b + ByteArray(4) +
            le32(0)
        assertEquals("abcdef", String(Lz4.frame(raw)))
    }

    @Test
    fun `lz4 linked block can reference the previous block`() {
        val first = literalBlock("abcd")
        val second = byteArrayOf(0x00, 0x04, 0x00)
        val raw = byteArrayOf(0x04, 0x22, 0x4D, 0x18, 0x40, 0x40, 0x00) +
            le32(first.size) + first + le32(second.size) + second + le32(0)
        assertEquals("abcdabcd", String(Lz4.frame(raw)))
    }

    @Test
    fun `independent lz4 blocks reject cross-block references`() {
        val first = literalBlock("abcd")
        val second = byteArrayOf(0x00, 0x04, 0x00)
        val raw = byteArrayOf(0x04, 0x22, 0x4D, 0x18, 0x60, 0x40, 0x00) +
            le32(first.size) + first + le32(second.size) + second + le32(0)
        val error = runCatching { Lz4.frame(raw) }.exceptionOrNull()
        assertTrue(error is IllegalArgumentException)
    }

    @Test
    fun `truncated lz4 blocks fail instead of returning a prefix`() {
        val truncated = byteArrayOf(0x02, 0x21, 0x4C, 0x18) + le32(1) + byteArrayOf(0xF0.toByte()) + le32(0)
        val error = runCatching { Lz4.legacy(truncated) }.exceptionOrNull()
        assertTrue(error is IllegalArgumentException)
    }

    @Test
    fun `lz4 frame without end mark fails`() {
        val first = literalBlock("abc")
        val raw = byteArrayOf(0x04, 0x22, 0x4D, 0x18, 0x60, 0x40, 0x00) +
            le32(first.size) + first
        val error = runCatching { Lz4.frame(raw) }.exceptionOrNull()
        assertTrue(error is IllegalArgumentException)
    }

    @Test
    fun `legacy lz4 rejects trailing partial block length`() {
        val block = literalBlock("abc")
        val raw = byteArrayOf(0x02, 0x21, 0x4C, 0x18) + le32(block.size) + block + le32(0) +
            byteArrayOf(1, 2)
        val error = runCatching { Lz4.legacy(raw) }.exceptionOrNull()
        assertTrue(error is IllegalArgumentException)
    }

    @Test
    fun `cross-kernel reference template is not treated as exact`() {
        assertTrue(WacomCalib.templateMatchesKernel(
            "5.15.194-android13-8-00019-gf4321180a397-ab15212794",
            "5.15.194-android13-8-00019-gf4321180a397-ab15212794",
        ))
        assertFalse(WacomCalib.templateMatchesKernel(
            "6.18.21-android17-5-g7fcbffcad3e1-ab16353812-4k",
            "5.15.194-android13-8-00019-gf4321180a397-ab15212794",
        ))
        assertFalse(WacomCalib.templateMatchesKernel("", "5.15.194-test"))
    }

    @Test
    fun `anchor layout moves event region after a larger BTF input_dev`() {
        val result = WacomCalib.fitAnchorLayout(
            preferred = mapOf(
                "c_off_h" to 512L,
                "c_off_p" to 640L,
                "c_off_d" to 800L,
                "c_off_e" to 2400L,
                "c_off_scratch" to 2560L,
                "c_off_fake" to 3000L,
            ),
            inputHandleSize = 88L,
            inputHandlerEventOffset = 24L,
            inputDevSize = 1656L,
            credBytes = 184L,
            inputBufferDataOffset = 86L,
        )
        assertTrue(result.problems.toString(), result.problems.isEmpty())
        assertEquals(2456L, result.offsets["c_off_e"])
        assertEquals(2560L, result.offsets["c_off_scratch"])
        assertEquals(3002L, result.offsets["c_off_fake"])
    }

    @Test
    fun `anchor layout moves later regions as one structure expands`() {
        val result = WacomCalib.fitAnchorLayout(
            preferred = mapOf(
                "c_off_h" to 512L,
                "c_off_p" to 640L,
                "c_off_d" to 800L,
                "c_off_e" to 2400L,
                "c_off_scratch" to 2560L,
                "c_off_fake" to 3000L,
            ),
            inputHandleSize = 88L,
            inputHandlerEventOffset = 24L,
            inputDevSize = 1800L,
            credBytes = 184L,
            inputBufferDataOffset = 86L,
        )
        assertTrue(result.problems.toString(), result.problems.isEmpty())
        assertEquals(2600L, result.offsets["c_off_e"])
        assertEquals(2616L, result.offsets["c_off_scratch"])
        assertEquals(3002L, result.offsets["c_off_fake"])
    }

    @Test
    fun `anchor layout fails closed when regions cannot fit`() {
        val result = WacomCalib.fitAnchorLayout(
            preferred = mapOf(
                "c_off_h" to 512L,
                "c_off_p" to 640L,
                "c_off_d" to 800L,
                "c_off_e" to 2400L,
                "c_off_scratch" to 2560L,
                "c_off_fake" to 3000L,
            ),
            inputHandleSize = 88L,
            inputHandlerEventOffset = 24L,
            inputDevSize = 3400L,
            credBytes = 184L,
            inputBufferDataOffset = 86L,
        )
        assertTrue(result.problems.any { it.contains("4096 B anchor") })
    }

    @Test
    fun `validator still rejects an unrepacked overlapping layout`() {
        val json = JSONObject(File("src/main/assets/uhidroot_profiles/template.json").readText())
        json.put("input_dev_size", 1656)
        val problems = WacomCalib.validate(json.toString(), udpSpray = false)
        assertTrue(problems.any { it.contains("c_off_d region overlaps c_off_e region") })
    }

    @Test
    fun `builtin profile passes the full payload validator with eight symbols`() {
        val builtin = File("src/main/assets/uhidroot_profiles/template.json").readText()
        val json = JSONObject(builtin)
        assertEquals(8, json.keys().asSequence().count { it.startsWith("sym_") })
        assertTrue(WacomCalib.validate(builtin, udpSpray = true).isEmpty())
    }

    @Test
    fun `validator catches the missing sym_ihe_default`() {
        val json = JSONObject(File("src/main/assets/uhidroot_profiles/template.json").readText())
        json.remove("sym_ihe_default")
        val problems = WacomCalib.validate(json.toString(), udpSpray = true)
        assertTrue(problems.any { it.contains("sym_ihe_default") })
    }

    @Test
    fun `validator enforces the udp spray geometry`() {
        val json = JSONObject(File("src/main/assets/uhidroot_profiles/template.json").readText())
        json.put("spray_len", 1500)
        val problems = WacomCalib.validate(json.toString(), udpSpray = true)
        assertTrue(problems.any { it.contains("spray_len + 48") })
    }

    @Test
    fun `build fails closed when btf is missing`() {
        val template = File("src/main/assets/uhidroot_profiles/template.json").readText()
        val release = JSONObject(template).getString("release")
        val built = WacomCalib.build(
            template = template,
            release = release,
            pageSize = 4096,
            image = ByteArray(0),
            relativeBase = 0,
            symbols = emptyMap(),
            btf = null,
        )
        assertFalse(built.ok)
        assertTrue(built.problems.any { it.contains("no BTF") })
    }
}
