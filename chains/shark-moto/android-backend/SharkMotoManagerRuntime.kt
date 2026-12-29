package roro.stellar.yuehong.shell

/** Immutable workbench selection passed to one Shark-Moto run. */
internal data class SharkMotoManagerRuntime(
    val packageName: String,
    val ksudPath: String,
    val managerName: String,
) {
    companion object {
        // The upstream runner embeds the package in a shell command, so reject shell syntax.
        private val packagePattern = Regex("[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z][A-Za-z0-9_]*)+")

        fun fromWorkbench(packageName: String, ksudPath: String): SharkMotoManagerRuntime {
            val selectedPackage = packageName.trim()
            require(packagePattern.matches(selectedPackage)) { "工作台管理器包名无效" }
            val selectedKsud = ksudPath.trim()
            require(selectedKsud.isNotEmpty()) { "请先在工作台选择带 ksud 的 ROOT 管理器" }
            // The runner receives the exact workbench package and ksud path. It does not
            // classify managers or query installed packages.
            return SharkMotoManagerRuntime(selectedPackage, selectedKsud, "kernelsu")
        }

        fun resolvedKsudPath(output: String): String? = output.lineSequence()
            .firstOrNull { it.startsWith("KSUD=") && " SOURCE=" in it }
            ?.removePrefix("KSUD=")
            ?.substringBefore(" SOURCE=")
    }
}
