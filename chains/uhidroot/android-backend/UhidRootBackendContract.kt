package roro.stellar.yuehong.uhidroot

/** Stable contract for the single source-built UHIDRoot native backend. */
object UhidRootBackendContract {
    const val CONTRACT_VERSION = 1
    const val BACKEND_NAME = "uhidroot"
    const val NATIVE_EXECUTABLE = "uhidroot"

    enum class Stage {
        CONFIGURATION,
        ENVIRONMENT,
        EXECUTION,
        MANAGER_HANDOFF,
        RESULT_VERIFICATION,
    }

    enum class ResultStatus {
        CONFIG_MISMATCH,
        PREPARE_FAILED,
        BACKEND_NOT_READY,
        HANDOFF_NOT_COMPLETE,
        SUCCESS,
        NEEDS_REBOOT,
        CANNOT_VERIFY,
    }
}
