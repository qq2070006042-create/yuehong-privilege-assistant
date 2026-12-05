package com.ghostlock.app.domain.usecase

import com.ghostlock.app.domain.model.CpuPair
import com.ghostlock.app.domain.repository.GhostlockRepository

class LoadKernelSnapshotUseCase(private val repository: GhostlockRepository) {
    suspend operator fun invoke() = repository.snapshot()
}

class SelectCpuPairUseCase(private val repository: GhostlockRepository) {
    operator fun invoke(index: Int) = repository.selectCpuPair(index)
}

class ImportOffsetsUseCase(private val repository: GhostlockRepository) {
    suspend operator fun invoke(documents: Map<String, String>) = repository.importOffsets(documents)
    suspend fun overwrite(documents: Map<String, String>) = repository.confirmImport(documents)
}

class ParseSourceUseCase(private val repository: GhostlockRepository) {
    suspend operator fun invoke(
        input: String,
        xblPath: String? = null,
        uefiPath: String? = null,
        vendorBootPath: String? = null,
        overwrite: Boolean = false,
        onLog: (String) -> Unit = {},
        persistResult: Boolean = true,
    ) = repository.parseSource(
        input,
        xblPath,
        uefiPath,
        vendorBootPath,
        overwrite,
        onLog,
        persistResult,
    )
}

class LoadAutomaticProfileCacheUseCase(private val repository: GhostlockRepository) {
    suspend operator fun invoke(release: String) = repository.loadAutomaticProfileCache(release)
}

class SaveAutomaticProfileCacheUseCase(private val repository: GhostlockRepository) {
    suspend operator fun invoke(release: String, document: String) =
        repository.saveAutomaticProfileCache(release, document)
}

class ResolveRomOtaSourceUseCase(private val repository: GhostlockRepository) {
    suspend operator fun invoke() = repository.resolveRomOtaSource()
}

class RunExploitUseCase(private val repository: GhostlockRepository) {
    suspend operator fun invoke(
        pair: CpuPair,
        useShizuku: Boolean,
        onLog: (String) -> Unit,
        profileBlob: ByteArray? = null,
        profileDocument: String? = null,
    ) = if (useShizuku) {
        repository.runExploitWithShizuku(pair, onLog, profileBlob, profileDocument)
    } else {
        repository.runExploit(pair, onLog, profileBlob, profileDocument)
    }
}

class ReadDocumentUseCase(private val repository: GhostlockRepository) {
    suspend operator fun invoke(uri: String) = repository.readDocument(uri)
    suspend fun cache(uri: String, fileName: String) = repository.cacheDocument(uri, fileName)
}
