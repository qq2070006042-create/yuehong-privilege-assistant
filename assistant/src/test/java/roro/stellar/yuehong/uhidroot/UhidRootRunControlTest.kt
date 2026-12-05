package roro.stellar.yuehong.uhidroot

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.util.concurrent.CancellationException
import org.junit.Assert.assertTrue
import org.junit.Test

class UhidRootRunControlTest {
    private class StubProcess : Process() {
        var destroyed = false
        override fun getOutputStream(): OutputStream = ByteArrayOutputStream()
        override fun getInputStream(): InputStream = ByteArrayInputStream(byteArrayOf())
        override fun getErrorStream(): InputStream = ByteArrayInputStream(byteArrayOf())
        override fun waitFor(): Int = 0
        override fun exitValue(): Int = 0
        override fun destroy() { destroyed = true }
    }

    @Test fun stopDestroysOwnedProcessAndRejectsNextStage() {
        val control = UhidRootRunner.RunControl()
        val process = StubProcess()
        control.track(process)
        control.stop()
        assertTrue(process.destroyed)
        assertTrue(control.isStopped)
        try {
            control.ensureRunning()
            throw AssertionError("stop must reject a later stage")
        } catch (_: CancellationException) {
        }
    }

    @Test fun stopBeforeProcessCreationRejectsLateProcess() {
        val control = UhidRootRunner.RunControl()
        val process = StubProcess()
        control.stop()
        try {
            control.track(process)
            throw AssertionError("late process must not run")
        } catch (_: CancellationException) {
            assertTrue(process.destroyed)
        }
    }
}
