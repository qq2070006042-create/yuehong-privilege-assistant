package roro.stellar.yuehong.shell

import android.os.Build
import android.system.Os
import android.util.Log
import java.io.ByteArrayOutputStream
import java.util.concurrent.atomic.AtomicReference
import java.util.Locale
import java.util.concurrent.TimeUnit

data class DeviceProfile(
    val brandName: String,
    val modelName: String,
    val systemVersion: String,
    val kernelVersion: String,
    val brandReliable: Boolean = true,
) {
    fun toJson(): String = buildString {
        appendLine("{")
        appendLine("  \"brandName\": \"${brandName.jsonEscape()}\",")
        appendLine("  \"modelName\": \"${modelName.jsonEscape()}\",")
        appendLine("  \"systemVersion\": \"${systemVersion.jsonEscape()}\",")
        appendLine("  \"kernelVersion\": \"${kernelVersion.jsonEscape()}\"")
        append("}")
    }

    companion object {
        fun collect(): DeviceProfile {
            // 使用独立原生命令读取系统属性，避免仅在当前应用进程内生效的 Build/getprop Hook。
            val properties = readSystemProperties()
            val modelName = firstSystemProperty(properties,
                "ro.product.marketname",
                "ro.product.market_name",
                "ro.product.vendor.marketname",
                "ro.product.vendor.market_name",
                "ro.vendor.product.marketname",
                "ro.vendor.product.market.name",
                "ro.product.odm.marketname",
                "ro.product.odm.market_name",
                "ro.product.system.marketname",
                "ro.config.marketing_name",
                "ro.vendor.oplus.market.name",
                "ro.oplus.market.name",
                "ro.vivo.market.name",
                "ro.vivo.product.model",
                "ro.product.model",
                "ro.product.vendor.model",
                "ro.product.odm.model",
                "ro.product.system.model",
            ).ifBlank { Build.MODEL.clean() }

            val brand = DeviceBrandResolver.resolve(properties, modelName, Build.BRAND, Build.MANUFACTURER)
            val brandName = brand.brandName
            if (!brand.reliable) {
                val candidates = DeviceBrandResolver.brandProperties.joinToString { "$it=${properties[it].orEmpty()}" }
                Log.i("DeviceProfile", "Brand unresolved: ${brand.reason}; $candidates")
            }
            val vendorIdentity = listOf(
                brandName,
                firstSystemProperty(properties, "ro.product.manufacturer"),
                Build.BRAND.clean(),
                Build.MANUFACTURER.clean(),
            ).joinToString(" ").lowercase(Locale.ROOT)

            val systemVersionProperties = when {
                vendorIdentity.containsAny("oneplus", "oppo", "oplus", "realme") -> arrayOf(
                    "ro.build.display.id",
                )

                vendorIdentity.containsAny("xiaomi", "redmi", "poco", "blackshark", "black shark") -> arrayOf(
                    "ro.build.version.incremental",
                    "ro.build.display.id",
                )

                vendorIdentity.containsAny("vivo", "iqoo", "bbk") -> arrayOf(
                    "ro.build.version.bbk",
                    "ro.vivo.os.build.display.id",
                    "ro.vivo.rom.version",
                    "ro.vivo.os.version",
                    "ro.build.version.incremental",
                    "ro.build.display.id",
                )

                vendorIdentity.containsAny("huawei") -> arrayOf(
                    "ro.huawei.build.display.id",
                    "ro.build.display.id",
                    "ro.build.version.incremental",
                    "ro.build.version.emui",
                    "hw_sc.build.platform.version",
                )

                vendorIdentity.containsAny("honor") -> arrayOf(
                    "ro.build.display.id",
                    "ro.build.version.magic",
                    "ro.build.version.incremental",
                )

                vendorIdentity.containsAny("samsung") -> arrayOf(
                    "ro.build.PDA",
                    "ro.build.version.incremental",
                    "ro.build.display.id",
                )

                vendorIdentity.containsAny("google", "pixel") -> arrayOf(
                    "ro.build.id",
                    "ro.build.display.id",
                    "ro.build.version.incremental",
                )

                vendorIdentity.containsAny("motorola", "lenovo", "zuk") -> arrayOf(
                    "ro.build.version.full",
                    "ro.build.display.id",
                    "ro.build.version.incremental",
                )

                vendorIdentity.containsAny("meizu") -> arrayOf(
                    "ro.build.display.id",
                    "ro.build.version.incremental",
                )

                vendorIdentity.containsAny("nubia", "redmagic", "red magic", "zte") -> arrayOf(
                    "ro.build.version.ota",
                    "ro.build.display.id",
                    "ro.build.version.incremental",
                    "ro.build.nubia.rom.name",
                )

                vendorIdentity.containsAny("asus", "rog") -> arrayOf(
                    "ro.build.version.incremental",
                    "ro.build.version.asus",
                    "ro.build.display.id",
                )

                vendorIdentity.containsAny("sony") -> arrayOf(
                    "ro.build.display.id",
                    "ro.build.version.incremental",
                )

                vendorIdentity.containsAny("nothing") -> arrayOf(
                    "ro.build.version.ota",
                    "ro.build.display.id",
                    "ro.build.version.incremental",
                )

                vendorIdentity.containsAny("lg", "lge") -> arrayOf(
                    "ro.lge.swversion",
                    "ro.build.version.incremental",
                    "ro.build.display.id",
                )

                vendorIdentity.containsAny("tecno", "infinix", "itel", "transsion", "nokia", "hmd") -> arrayOf(
                    "ro.build.display.id",
                    "ro.build.version.incremental",
                    "ro.build.id",
                )

                else -> arrayOf(
                    "ro.build.version.ota",
                    "ro.build.version.incremental",
                    "ro.build.display.id",
                    "ro.build.id",
                )
            }

            val systemVersion = firstSystemProperty(properties, *systemVersionProperties).ifBlank {
                Build.VERSION.INCREMENTAL.clean().ifBlank { Build.DISPLAY.clean() }
            }

            val kernelVersion = runCommand("/system/bin/uname", "-r")
                .ifBlank { runCatching { Os.uname().release }.getOrNull().clean() }

            return DeviceProfile(
                brandName = brandName,
                modelName = modelName,
                systemVersion = systemVersion,
                kernelVersion = kernelVersion,
                brandReliable = brand.reliable,
            )
        }

        private fun firstSystemProperty(properties: Map<String, String>, vararg names: String): String =
            names.firstNotNullOfOrNull { properties[it].clean().takeIf(String::isNotBlank) }.orEmpty()

        private fun readSystemProperties(): Map<String, String> =
            runCommand("/system/bin/getprop").lineSequence().mapNotNull { line ->
                PROPERTY_LINE.matchEntire(line)?.let { it.groupValues[1] to it.groupValues[2] }
            }.toMap()

        private fun runCommand(vararg command: String): String {
            // Drain stdout while waiting: a full getprop snapshot can exceed the pipe buffer.
            // Never merge stderr into attribute values. Both timeout and output size are bounded.
            val process = runCatching { ProcessBuilder(*command).start() }.getOrNull() ?: return ""
            val result = AtomicReference<String?>(null)
            val reader = Thread({
                runCatching {
                    process.inputStream.use { input ->
                        val output = ByteArrayOutputStream()
                        val buffer = ByteArray(4096)
                        while (true) {
                            val count = input.read(buffer)
                            if (count < 0) break
                            if (output.size() + count > MAX_COMMAND_OUTPUT_BYTES) {
                                process.destroyForcibly()
                                return@use
                            }
                            output.write(buffer, 0, count)
                        }
                        result.set(output.toString(Charsets.UTF_8.name()))
                    }
                }
            }, "device-properties-reader").apply { isDaemon = true }
            reader.start()
            return try {
                if (!process.waitFor(COMMAND_TIMEOUT_SECONDS, TimeUnit.SECONDS)) ""
                else if (process.exitValue() != 0) ""
                else {
                    reader.join(200)
                    result.get().clean()
                }
            } catch (_: Throwable) {
                ""
            } finally {
                runCatching { process.destroyForcibly() }
                runCatching { process.inputStream.close() }
                runCatching { process.errorStream.close() }
                runCatching { process.outputStream.close() }
            }
        }

        private val PROPERTY_LINE = Regex("^\\[([^\\]]+)]: \\[(.*)]$")
        private const val MAX_COMMAND_OUTPUT_BYTES = 512 * 1024
        private const val COMMAND_TIMEOUT_SECONDS = 2L
    }
}

private fun String.containsAny(vararg values: String): Boolean =
    values.any(::contains)

private fun String?.clean(): String {
    val value = orEmpty().trim()
    return value.takeUnless { it.equals(Build.UNKNOWN, ignoreCase = true) }.orEmpty()
}

private fun String.jsonEscape(): String = buildString(length) {
    for (character in this@jsonEscape) {
        when (character) {
            '\\' -> append("\\\\")
            '"' -> append("\\\"")
            '\n' -> append("\\n")
            '\r' -> append("\\r")
            '\t' -> append("\\t")
            else -> append(character)
        }
    }
}
