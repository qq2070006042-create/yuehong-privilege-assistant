package roro.stellar.shared.logging

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.charset.StandardCharsets
import java.nio.file.Files

class PrivilegeRunLogStoreTest {

    @Test
    fun chineseMetadataAndBodyRoundTripAsUtf8() {
        val dir = Files.createTempDirectory("privilege-run-logs").toFile()
        try {
            val store = PrivilegeRunLogStore(dir)
            val session = store.begin(
                runId = 7,
                device = "小米 2210132C",
                kernel = "6.6.118-android15",
                profile = "内置完整档案",
            )
            session.append("解析阶段：中文日志正常显示")
            session.finish(RunResult.FAILED, exitCode = 1, durationMs = 1250L)

            val meta = store.listRuns().single()
            assertEquals("小米 2210132C", meta.device)
            assertEquals("内置完整档案", meta.profile)
            assertTrue(store.readBody(meta).single().endsWith("解析阶段：中文日志正常显示"))
            assertTrue(store.textOf(meta).contains("# Profile：内置完整档案"))
            assertTrue(store.textOf(meta).contains("# 结果：失败 (exit=1)"))

            val raw = String(Files.readAllBytes(meta.file.toPath()), StandardCharsets.UTF_8)
            assertTrue(raw.contains("# profile=内置完整档案"))
            assertTrue(raw.contains("解析阶段：中文日志正常显示"))
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun onlyFreshStructuredSuccessGenerationMarksRunSuccessful() {
        assertFalse(isFreshRunSuccess(startGeneration = 5, currentGeneration = 5))
        assertFalse(isFreshRunSuccess(startGeneration = 5, currentGeneration = 4))
        assertTrue(isFreshRunSuccess(startGeneration = 5, currentGeneration = 6))
    }

    @Test
    fun explicitNonzeroTerminalExitCorrectsLegacySuccessRecord() {
        val dir = Files.createTempDirectory("legacy-privilege-run-log").toFile()
        try {
            val store = PrivilegeRunLogStore(dir)
            val session = store.begin(8, "Xiaomi 2210132C", "6.6.118-android15", "内置完整档案")
            session.append("phase success=1")
            session.append("result: exploit failed (exit code=1)")
            session.append("exit code=1")
            // Simulate a record persisted by the old keyword-based success check.
            session.finish(RunResult.SUCCESS, exitCode = null, durationMs = 1250L)

            assertEquals(RunResult.FAILED, store.listRuns().single().result)
        } finally {
            dir.deleteRecursively()
        }
    }
}
