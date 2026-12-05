package roro.stellar.yuehong.uhidroot.calib

/**
 * 小端读取。BTF / LZ4 / boot 头都是 LE，之前三份逐字节实现（`u32` 两份、`le32` 一份）完全重复。
 * 这些函数在标定热路径里，保持无分配、无 ByteBuffer 包装。
 */
internal fun ByteArray.u16le(at: Int): Int =
    (this[at].toInt() and 0xFF) or
        ((this[at + 1].toInt() and 0xFF) shl 8)

internal fun ByteArray.u32le(at: Int): Int =
    (this[at].toInt() and 0xFF) or
        ((this[at + 1].toInt() and 0xFF) shl 8) or
        ((this[at + 2].toInt() and 0xFF) shl 16) or
        ((this[at + 3].toInt() and 0xFF) shl 24)

internal fun ByteArray.u64le(at: Int): Long =
    (u32le(at).toLong() and 0xFFFF_FFFFL) or (u32le(at + 4).toLong() shl 32)
