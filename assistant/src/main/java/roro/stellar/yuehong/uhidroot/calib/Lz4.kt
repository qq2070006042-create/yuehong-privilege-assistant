package roro.stellar.yuehong.uhidroot.calib

/**
 * 9.405: 有些机型的 boot.img 里 kernel 段是压缩的（HONOR/高通系常见 legacy lz4 frame，
 * GKI 也有标准 lz4 frame 和 gzip）。标定要扫 kallsyms 和 .BTF，必须先把这一段解开。
 *
 * 只做解压，不做压缩；纯 Kotlin，无依赖（NDK 里没有 lz4，App 也不想为一个解压器塞 .so）。
 */
internal object Lz4 {

    /** 自增长输出缓冲；linked block 可以回读此前块写出的字节。 */
    private class Sink(capacity: Int) {
        var buf = ByteArray(capacity)
        var len = 0

        fun ensure(extra: Int) {
            val need = len + extra
            if (need <= buf.size) return
            var cap = buf.size
            while (cap < need) cap = if (cap < 1 shl 20) cap * 2 else cap + (cap shr 1)
            buf = buf.copyOf(cap)
        }

        fun finish(): ByteArray = buf.copyOf(len)
    }


    /**
     * 解一个 LZ4 block，直接写进 sink。
     *
     * @param blockStart 当前块允许回读的起点：独立块传 sink.len（禁止跨块回读），
     *                   linked block 传 0（允许回读整个已输出缓冲）。
     * @return false 表示块被截断或 offset 越界；调用方必须整体失败，不能返回部分结果。
     */
    private fun decodeBlock(src: ByteArray, from: Int, to: Int, sink: Sink, blockStart: Int): Boolean {
        var ip = from
        while (ip < to) {
            val token = src[ip++].toInt() and 0xFF
            var lit = token ushr 4
            if (lit == 15) {
                while (true) {
                    if (ip >= to) return false
                    val b = src[ip++].toInt() and 0xFF
                    lit += b
                    if (b != 255) break
                }
            }
            if (lit > 0) {
                if (ip + lit > to) return false
                sink.ensure(lit)
                System.arraycopy(src, ip, sink.buf, sink.len, lit)
                sink.len += lit
                ip += lit
            }
            if (ip >= to) break
            if (ip + 1 >= to) return false
            val offset = (src[ip].toInt() and 0xFF) or ((src[ip + 1].toInt() and 0xFF) shl 8)
            ip += 2
            var match = token and 0x0F
            if (match == 15) {
                while (true) {
                    if (ip >= to) return false
                    val b = src[ip++].toInt() and 0xFF
                    match += b
                    if (b != 255) break
                }
            }
            match += 4
            if (offset <= 0 || offset > sink.len - blockStart) return false
            sink.ensure(match)
            var mp = sink.len - offset
            var remaining = match
            if (offset >= match) {
                System.arraycopy(sink.buf, mp, sink.buf, sink.len, match)
                sink.len += match
            } else {
                while (remaining-- > 0) sink.buf[sink.len++] = sink.buf[mp++]
            }
        }
        return true
    }

    /** legacy frame: 0x184C2102 之后是一串 [le32 size][block]，size 高位置 1 表示未压缩。 */
    fun legacy(src: ByteArray): ByteArray {
        val sink = Sink(maxOf(src.size * 3, 1 shl 22))
        var ip = 4
        while (ip + 4 <= src.size) {
            val raw = src.u32le(ip)
            ip += 4
            if (raw == 0) break
            val plain = raw and 0x7FFFFFFF
            if (plain <= 0 || ip + plain > src.size) {
                throw IllegalArgumentException("truncated LZ4 legacy block")
            }
            if (raw < 0) {
                sink.ensure(plain)
                System.arraycopy(src, ip, sink.buf, sink.len, plain)
                sink.len += plain
            } else {
                /* legacy 块相互独立：只允许块内回读。 */
                if (!decodeBlock(src, ip, ip + plain, sink, sink.len)) {
                    throw IllegalArgumentException("malformed LZ4 legacy block")
                }
            }
            ip += plain
        }
        if (ip != src.size) throw IllegalArgumentException("truncated LZ4 legacy frame")
        return sink.finish()
    }

    /** standard frame: 0x184D2204 + FLG/BD[/contentSize][/dictID]/HC，块同样 [le32 size]。 */
    fun frame(src: ByteArray): ByteArray {
        val sink = Sink(maxOf(src.size * 3, 1 shl 22))
        var ip = 4
        if (ip + 2 > src.size) throw IllegalArgumentException("truncated LZ4 frame header")
        val flg = src[ip].toInt() and 0xFF
        ip += 2 // FLG + BD
        if (flg and 0x08 != 0) ip += 8 // content size
        if (flg and 0x01 != 0) ip += 4 // dict id
        ip += 1 // header checksum
        if (ip > src.size) throw IllegalArgumentException("truncated LZ4 frame header")
        val independent = flg and 0x20 != 0
        while (ip + 4 <= src.size) {
            val raw = src.u32le(ip)
            ip += 4
            if (raw == 0) { // end mark
                if (flg and 0x04 != 0) {
                    if (ip + 4 > src.size) throw IllegalArgumentException("truncated LZ4 content checksum")
                    ip += 4
                }
                return sink.finish()
            }
            val plain = raw and 0x7FFFFFFF
            if (plain <= 0 || ip + plain > src.size) {
                throw IllegalArgumentException("truncated LZ4 frame block")
            }
            if (raw < 0) {
                sink.ensure(plain)
                System.arraycopy(src, ip, sink.buf, sink.len, plain)
                sink.len += plain
            } else {
                val blockStart = if (independent) sink.len else 0
                if (!decodeBlock(src, ip, ip + plain, sink, blockStart)) {
                    throw IllegalArgumentException("malformed LZ4 frame block")
                }
            }
            ip += plain
            /* Block Checksum 标志（FLG bit 4）：每块 payload 后跟 4 字节校验和。 */
            if (flg and 0x10 != 0) {
                if (ip + 4 > src.size) throw IllegalArgumentException("truncated LZ4 block checksum")
                ip += 4
            }
        }
        throw IllegalArgumentException("LZ4 frame is missing its end mark")
    }
}
