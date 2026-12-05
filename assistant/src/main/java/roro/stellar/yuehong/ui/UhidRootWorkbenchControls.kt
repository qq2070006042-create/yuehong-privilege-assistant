@file:OptIn(androidx.compose.material3.ExperimentalMaterial3Api::class)

package roro.stellar.yuehong.ui

import android.net.Uri
import android.os.Build
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import kotlin.coroutines.resume
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.Job
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext
import roro.stellar.yuehong.R
import roro.stellar.yuehong.shell.StellarShellController
import roro.stellar.yuehong.uhidroot.UhidRootConfigValidator
import roro.stellar.yuehong.uhidroot.UhidRootPreparation
import roro.stellar.yuehong.uhidroot.UhidRootRunner
import roro.stellar.yuehong.uhidroot.UhidRootStrategy

/** UHIDRoot controls embedded into the assistant's shared workbench card. */
@Composable
fun UhidRootWorkbenchControls(
    shell: StellarShellController,
    wirelessReady: Boolean,
    managerPackage: String,
    ksudPath: String,
    log: String,
    onLogChanged: (String) -> Unit,
    onRunningChanged: (Boolean) -> Unit,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val preparation = remember(context.applicationContext) {
        UhidRootPreparation(context.applicationContext)
    }
    val currentManagerPackage by rememberUpdatedState(managerPackage)
    val currentKsudPath by rememberUpdatedState(ksudPath)
    val currentOnLogChanged by rememberUpdatedState(onLogChanged)
    val currentOnRunningChanged by rememberUpdatedState(onRunningChanged)
    val logMessages = remember { Channel<String>(Channel.UNLIMITED) }
    var currentLog by remember { mutableStateOf(log) }
    var otaUrl by rememberSaveable { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    var parsingBoot by remember { mutableStateOf(false) }
    var runningRun by remember { mutableStateOf(false) }
    var runJob by remember { mutableStateOf<Job?>(null) }
    var activeRunControl by remember { mutableStateOf<UhidRootRunner.RunControl?>(null) }

    // IO preparation and Native callbacks only enqueue; Compose state is written on Main.
    LaunchedEffect(logMessages) {
        for (message in logMessages) {
            currentLog = (currentLog + message).takeLast(96 * 1024)
            currentOnLogChanged(currentLog)
        }
    }

    fun appendLog(message: String) {
        logMessages.trySend(message)
    }

    fun parseLocalBoot(uri: Uri) {
        if (busy) return
        busy = true
        parsingBoot = true
        currentOnRunningChanged(true)
        scope.launch {
            try {
                appendLog("[UHIDRoot] 开始解析本地 boot.img\n")
                val prepared = withContext(Dispatchers.IO) {
                    val coroutine = currentCoroutineContext()
                    preparation.parseLocalBoot(uri, UhidRootConfigValidator.runtimeSnapshot()) { message ->
                        coroutine.ensureActive()
                        appendLog(message)
                    }
                }
                appendLog("[UHIDRoot] 本地 boot 已解析并缓存：${prepared.release}（${prepared.source}）\n")
            } catch (error: CancellationException) {
                throw error
            } catch (error: Exception) {
                appendLog("[UHIDRoot] 本地 boot 解析失败：${error.message ?: error.javaClass.simpleName}\n")
            } finally {
                withContext(NonCancellable + Dispatchers.Main.immediate) {
                    parsingBoot = false
                    busy = false
                    currentOnRunningChanged(false)
                }
            }
        }
    }

    val bootPicker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        uri?.let(::parseLocalBoot)
    }

    fun startRun() {
        if (busy || !wirelessReady) return
        val requestedOtaUrl = otaUrl.trim()
        val control = UhidRootRunner.RunControl()
        activeRunControl = control
        busy = true
        runningRun = true
        currentOnRunningChanged(true)
        runJob = scope.launch {
            try {
                appendLog("[UHIDRoot] 检查 Stellar 权限…\n")
                val granted = suspendCancellableCoroutine<Boolean> { continuation ->
                    shell.ensurePermission(
                        onGranted = {
                            if (continuation.isActive) continuation.resume(true)
                        },
                        onDenied = {
                            if (continuation.isActive) continuation.resume(false)
                        },
                    )
                }
                if (!granted) {
                    appendLog("[UHIDRoot] Stellar 权限未就绪，已停止。\n")
                    return@launch
                }

                val runtime = UhidRootConfigValidator.runtimeSnapshot()
                val strategy = UhidRootStrategy.forRuntime(runtime.kernelRelease, Build.DEVICE)
                UhidRootStrategy.compatibilityError(strategy, runtime.kernelRelease, Build.DEVICE)?.let {
                    throw IllegalStateException(it)
                }
                appendLog("[UHIDRoot] 内核版本自动匹配：${runtime.kernelRelease} → ${strategy.label}\n")
                // Resolve after preparation so an asynchronously refreshed manager is not stale.
                val selectedManager = currentManagerPackage
                val selectedKsud = currentKsudPath
                val result = withContext(Dispatchers.IO) {
                    var upstreamTool = false
                    val profileText = if (strategy.requiresProfile) {
                        val prepared = preparation.prepareForRun(requestedOtaUrl, runtime, ::appendLog)
                        upstreamTool = prepared.upstreamTool
                        val validation = UhidRootConfigValidator.validate(
                            prepared.json,
                            runtime,
                            selectedManager,
                            selectedKsud,
                        )
                        appendLog("[UHIDRoot] 配置来源：${prepared.source}；${validation.summary}\n")
                        validation.warnings.forEach { appendLog("[UHIDRoot] WARNING: $it\n") }
                        check(validation.ready) { validation.errors.joinToString("；") }
                        prepared.json
                    } else {
                        check(selectedManager.isNotBlank()) { "未选择 KernelSU 管理器" }
                        ""
                    }
                    UhidRootRunner.run(
                        context = context,
                        profileText = profileText,
                        managerPackage = selectedManager,
                        ksudPath = selectedKsud,
                        onOutput = ::appendLog,
                        runControl = control,
                        strategy = strategy,
                        upstreamTool = upstreamTool,
                    )
                }
                appendLog("[UHIDRoot] exit=${result.exitCode}\n")
                appendLog(
                    context.getString(
                        if (result.handoffVerified) R.string.uhidroot_handoff_verified
                        else R.string.uhidroot_handoff_unverified,
                    ) + "\n",
                )
            } catch (error: CancellationException) {
                appendLog("[UHIDRoot] 已停止；若 Native 已开始，设备侧状态需重新检查。\n")
                throw error
            } catch (error: Exception) {
                if (control.isStopped) appendLog("[UHIDRoot] 已停止；设备侧状态需重新检查。\n")
                else appendLog("[UHIDRoot] ERROR: ${error.message ?: error.javaClass.simpleName}\n")
            } finally {
                withContext(NonCancellable + Dispatchers.Main.immediate) {
                    activeRunControl = null
                    runJob = null
                    runningRun = false
                    busy = false
                    currentOnRunningChanged(false)
                }
            }
        }
    }

    fun stopRun() {
        activeRunControl?.stop()
        runJob?.cancel()
        appendLog("[UHIDRoot] 正在停止…\n")
    }

    Column(
        modifier = Modifier.fillMaxWidth(),
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        OutlinedTextField(
            modifier = Modifier.fillMaxWidth(),
            value = otaUrl,
            onValueChange = { otaUrl = it },
            enabled = wirelessReady && !busy,
            label = { Text("OTA 链接（可选）") },
            placeholder = { Text("留空时自动通过 ROM V2 获取") },
            singleLine = true,
            shape = MaterialTheme.shapes.medium,
            keyboardOptions = KeyboardOptions(
                keyboardType = KeyboardType.Uri,
                imeAction = ImeAction.Done,
            ),
        )
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            OutlinedButton(
                modifier = Modifier.weight(1f).height(46.dp),
                enabled = wirelessReady && !busy,
                shape = MaterialTheme.shapes.medium,
                onClick = { bootPicker.launch(arrayOf("*/*")) },
            ) {
                Text(if (parsingBoot) "解析中…" else "解析本地 boot")
            }
            if (runningRun) {
                OutlinedButton(
                    modifier = Modifier.weight(1f).height(46.dp),
                    shape = MaterialTheme.shapes.medium,
                    onClick = ::stopRun,
                ) {
                    Text("停止")
                }
            } else {
                Button(
                    modifier = Modifier.weight(1f).height(46.dp),
                    enabled = wirelessReady && !busy,
                    shape = MaterialTheme.shapes.medium,
                    onClick = ::startRun,
                ) {
                    Text("开始提权")
                }
            }
        }
    }
}
