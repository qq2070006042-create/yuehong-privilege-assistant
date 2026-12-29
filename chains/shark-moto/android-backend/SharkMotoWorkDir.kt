package roro.stellar.yuehong.shell

/**
 * Remote work-directory contract between the Kotlin runner and the native
 * Shark-Moto worker (derived plant_core.inc, gate branch).
 *
 * The gate route writes ko.bin / ko_bound.bin from the root worker with an
 * unlabeled SELinux label, so the shell (uid 2000) cannot unlink them under
 * Enforcing and a plain `rm -rf` of the work dir is denied. The worker removes
 * its own files and, on its next run, sweeps every `<dir>.stale-*` as root;
 * the Kotlin side renames a directory it cannot delete to exactly that shape.
 */
internal object SharkMotoWorkDir {
    const val REMOTE_DIR = "/data/local/tmp/yh-shark-moto"
    const val STALE_SUFFIX = ".stale-"

    /** Must stay matched by the worker sweep glob `'<dir>'.stale-*`. */
    fun staleDir(remoteDir: String, nowMs: Long): String = "$remoteDir$STALE_SUFFIX$nowMs"
}
