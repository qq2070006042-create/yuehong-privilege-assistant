package roro.stellar.yuehong.uhidroot.calib

import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * 从 arm64 kernel Image 里还原 kallsyms。
 * 算法参考上游 CVE-2026-99491 仓库的 find-kallsyms 脚本（本仓不包含该脚本）。
 *
 * 支持两种布局：
 *
 * **A. 6.4+（新）**
 *   num_syms u32 | names | markers | token_table | token_index | offsets | relative_base u64
 *
 * **B. 6.1 / 5.15（旧）**
 *   offsets | relative_base | num_syms | pad | names | markers | … | token_table | token_index
 *   注意两点差异：offsets 在 names 之前；token_table 不紧跟 markers（中间夹着别的东西），
 *   只能靠"256 个可打印串 + token_index 逐项对得上"来定位。
 *
 * **C. 4.19 / 5.4 vendor（无 relative base）**
 *   addresses u64[] | num_syms u32 | names | markers | token_table | token_index
 *   地址是绝对值，不走 offsets+base 的加减；判据是整表为非降序内核 VA、首项页对齐、
 *   且首项必须落在 `_text` 那个符号上。
 *
 * 锚点统一用 markers（从 0 起、步长稳定的升序 u32 数组）。
 *
 * 真实镜像验证：
 *   - 6.6.118-android15-8-g554929766a0d：111075 个符号，与源码常量逐位一致
 *   - 6.1.157-android14-11-g19a495a97bff：106614 个符号，
 *     `_text` = base+0、`posix_cpu_timer_del` = base+0x88c948（与固件 JSON 一致）
 */
object KallsymsFinder {

    data class Result(
        val symbols: Map<String, Long>,
        val numSyms: Int,
        val relativeBase: Long,
        val markersOffset: Int,
    )

    private const val MIN_MARKERS = 128
    private const val MAX_MARKERS = 4096
    private const val STEP_MIN = 32
    private const val STEP_MAX = 20000
    private const val NAME_WINDOW = 8 * 1024 * 1024
    private const val TOKEN_SCAN_WINDOW = 4 * 1024 * 1024
    private val IDENT = Regex("^[A-Za-z_.$][A-Za-z0-9_.$]*$")

    private fun align(v: Int, a: Int) = (v + a - 1) and (a - 1).inv()

    fun find(image: ByteArray, onProgress: (String) -> Unit = {}): Result? {
        val buf = ByteBuffer.wrap(image).order(ByteOrder.LITTLE_ENDIAN)

        onProgress("扫描 markers…")
        val markerCandidates = findMarkers(buf, image.size)
        if (markerCandidates.isEmpty()) return null
        onProgress("markers 候选 ${markerCandidates.size} 组")

        for ((markersOff, mCount) in markerCandidates) {
            val markers = IntArray(mCount) { buf.getInt(markersOff + 4 * it) }

            // A. 6.4+ 布局
            modernLayout(buf, image, markersOff, markers, onProgress)?.let { return it }
            // B. 旧布局（offsets/base 在 names 前，token 表要扫描定位）
            onProgress("新布局不匹配，尝试旧布局（6.1/5.15）…")
            legacyLayout(buf, image, markersOff, markers, onProgress)?.let { return it }
            // C. 绝对地址表（4.19 / 5.4 vendor，没有 BASE_RELATIVE）
            absoluteLayout(buf, image, markersOff, markers, onProgress)?.let { return it }
        }
        return null
    }

    // ------------------------------------------------------------ 布局 A（6.4+）

    private fun modernLayout(
        buf: ByteBuffer,
        image: ByteArray,
        markersOff: Int,
        markers: IntArray,
        onProgress: (String) -> Unit,
    ): Result? {
        val mCount = markers.size
        val tableOff = align(markersOff + 4 * mCount, 8)
        val parsed = parseTokens(image, tableOff) ?: return null
        val tokens = parsed.first
        val tableEnd = parsed.second

        val tiOff = findTokenIndex(buf, tableEnd) ?: return null
        val offsetsOff = align(tiOff + 512, 4)

        val namesStart = findNamesStart(buf, image, tokens, markersOff, markers, onProgress) ?: run {
            onProgress("旧布局：没找到 names 起点")
            return null
        }

        onProgress("解码符号表…")
        val walked = walkNames(buf, namesStart, markersOff, mCount)
        val count = walked.first
        if (count <= 0 || walked.second.size < mCount) return null
        if (!markersMatch(walked.second, markers)) return null

        val baseOff = align(offsetsOff + 4 * count, 8)
        if (baseOff + 8 > image.size) return null
        val base = buf.getLong(baseOff)
        if (!plausibleBase(base)) return null

        val symbols = buildSymbols(buf, image, tokens, namesStart, count, offsetsOff, base)
        if (symbols.isEmpty()) return null
        if (!sanityOk(symbols, base)) return null
        onProgress("符号 ${symbols.size} 个，base=${hex(base)}（新布局）")
        return Result(symbols, count, base, markersOff)
    }

    // ------------------------------------------------------- 布局 B（6.1/5.15）

    private fun legacyLayout(
        buf: ByteBuffer,
        image: ByteArray,
        markersOff: Int,
        markers: IntArray,
        onProgress: (String) -> Unit,
    ): Result? {
        val mCount = markers.size

        // 1) token 表：从 markers 之后扫描，用 token_index 逐项校验
        onProgress("旧布局：扫描 token 表（从 0x${(markersOff + 4 * mCount).toString(16)} 起）")
        val tokens = scanTokenTable(buf, image, markersOff + 4 * mCount) ?: run {
            onProgress("旧布局：没找到 token 表")
            return null
        }
        // 2) names 起点：走 256 条要正好等于 markers[1]
        val namesStart = findNamesStart(buf, image, tokens, markersOff, markers, onProgress) ?: run {
            onProgress("旧布局：没找到 names 起点")
            return null
        }
        onProgress("旧布局：names @ 0x${namesStart.toString(16)}")

        val walked = walkNames(buf, namesStart, markersOff, mCount)
        val count = walked.first
        if (count <= 0) { onProgress("旧布局：names 走不通"); return null }
        if (!markersMatch(walked.second, markers)) {
            onProgress("旧布局：markers 对不上（count=$count）")
            return null
        }

        // 3) offsets 数组 + relative_base：在 names 之前回溯定位
        //    判据：base 是 4 KiB 对齐的内核 VA，且 base - 4*count 处 offsets[0] == 0
        //    （符号 0 就是 _text，偏移必为 0），再抽样检查单调性
        onProgress("旧布局：回溯定位 offsets/base…")
        val located = findOffsetsAndBase(buf, namesStart, count) ?: run {
            onProgress("旧布局：没找到 offsets/base")
            return null
        }
        val (offsetsOff, base) = located

        val symbols = buildSymbols(buf, image, tokens, namesStart, count, offsetsOff, base)
        if (symbols.isEmpty()) return null
        if (!sanityOk(symbols, base)) {
            onProgress("旧布局：_text 与 base 对不上")
            return null
        }
        onProgress("符号 ${symbols.size} 个，base=${hex(base)}（旧布局）")
        return Result(symbols, count, base, markersOff)
    }

    // ----------------------------------------------- 布局 C（4.19/5.4 绝对地址表）

    /**
     * 老 vendor 内核（没开 CONFIG_KALLSYMS_BASE_RELATIVE）的 kallsyms_addresses 是
     * 一串 u64 绝对地址。结构位置比 A/B 更靠前：addresses | num_syms | names | markers | …
     * 所以只看名字表（markers 反推）与地址表这两段，不再需要 offsets/base。
     */
    private fun absoluteLayout(
        buf: ByteBuffer,
        image: ByteArray,
        markersOff: Int,
        markers: IntArray,
        onProgress: (String) -> Unit,
    ): Result? {
        val mCount = markers.size
        val tokens = scanTokenTable(buf, image, markersOff + 4 * mCount) ?: run {
            onProgress("绝对表：没找到 token 表")
            return null
        }
        val namesStart = findNamesStart(buf, image, tokens, markersOff, markers, onProgress) ?: run {
            onProgress("绝对表：没找到 names 起点")
            return null
        }
        val walked = walkNames(buf, namesStart, markersOff, mCount)
        val count = walked.first
        if (count <= 0) { onProgress("绝对表：names 走不通"); return null }
        if (!markersMatch(walked.second, markers)) {
            onProgress("绝对表：markers 对不上（count=$count）")
            return null
        }
        val addrOff = findAbsoluteTable(buf, namesStart, count) ?: run {
            onProgress("绝对表：没找到 addresses")
            return null
        }
        val symbols = buildSymbolsAbs(buf, image, tokens, namesStart, count, addrOff)
        if (symbols.isEmpty()) return null
        val base = buf.getLong(addrOff)
        if (!sanityOk(symbols, base)) {
            onProgress("绝对表：_text 与首项地址对不上")
            return null
        }
        onProgress("符号 ${symbols.size} 个，base=${hex(base)}（绝对地址表）")
        return Result(symbols, count, base, markersOff)
    }

    /**
     * 在 names 之前找 addresses 数组：num_syms 紧跟在数组尾部（4 字节），
     * 所以起点只可能在 namesStart - 8*count - 0..64 之间。整表必须非降序内核 VA。
     */
    private fun findAbsoluteTable(buf: ByteBuffer, namesStart: Int, count: Int): Int? {
        for (delta in 0..64 step 4) {
            val off = namesStart - 8 * count - delta
            if (off < 8) continue
            val first = buf.getLong(off)
            if (!plausibleAddr(first) || (first and 0xFFF) != 0L) continue
            if (!looksAscendingAbs(buf, off, count)) continue
            val last = buf.getLong(off + 8 * (count - 1))
            if (!plausibleAddr(last)) continue
            return off
        }
        return null
    }

    private fun looksAscendingAbs(buf: ByteBuffer, off: Int, count: Int): Boolean {
        if (count < 16) return false
        val step = maxOf(1, count / 64)
        var prev = buf.getLong(off)
        if (!plausibleAddr(prev)) return false
        var i = step
        while (i < count) {
            val v = buf.getLong(off + 8 * i)
            if (!plausibleAddr(v) || v < prev) return false
            prev = v
            i += step
        }
        return true
    }

    private fun plausibleAddr(v: Long): Boolean {
        val u = v.toULong()
        /* arm64 内核映射都在 0xffff0000_00000000 以上；旧实现的上界比下界还小，恒假。 */
        return u >= 0xFFFF000000000000uL
    }

    private fun buildSymbolsAbs(
        buf: ByteBuffer,
        image: ByteArray,
        tokens: Array<ByteArray>,
        namesStart: Int,
        count: Int,
        addrOff: Int,
    ): Map<String, Long> {
        val symbols = HashMap<String, Long>(count * 2)
        var q = namesStart
        for (i in 0 until count) {
            val packedHdr = readRecordHeaderPacked(image, q)
            val nameAt = (packedHdr ushr 32).toInt()
            val len = (packedHdr and 0xFFFF_FFFFL).toInt()
            if (len <= 0 || nameAt + len > image.size) break
            q = nameAt
            val raw = ByteArray(len)
            System.arraycopy(image, q, raw, 0, len)
            q += len
            val name = decodeName(tokens, raw)
            if (name.length >= 2) {
                symbols.putIfAbsent(name.substring(1), buf.getLong(addrOff + 8 * i))
            }
        }
        return symbols
    }

    /** 在 markers 之后窗口内找 token 表：256 个可打印 NUL 串，且后面的 u16[256] 与各项起点一致。 */
    private fun scanTokenTable(buf: ByteBuffer, image: ByteArray, from: Int): Array<ByteArray>? {
        val end = minOf(from + TOKEN_SCAN_WINDOW, image.size - 1024)
        var p = maxOf(0, from)
        while (p < end) {
            val parsed = parseTokens(image, p)
            if (parsed != null) {
                val tokens = parsed.first
                val tableEnd = parsed.second
                // token_index 可能带 0..6 字节对齐
                for (delta in 0..32) {
                    val ti = tableEnd + delta
                    if (ti + 512 > image.size) continue
                    if (buf.getShort(ti) != 0.toShort()) continue
                    var ok = true
                    var prev = -1
                    for (i in 0 until 256) {
                        val v = buf.getShort(ti + 2 * i).toInt() and 0xFFFF
                        if (v < prev) { ok = false; break }
                        prev = v
                    }
                    // 逐项与真实起点比对（强校验）
                    if (ok) {
                        var startsOk = 0
                        var q = p
                        for (i in 0 until 256) {
                            val v = buf.getShort(ti + 2 * i).toInt() and 0xFFFF
                            if (p + v == q) startsOk++
                            var z = q
                            while (z < image.size && image[z] != 0.toByte()) z++
                            q = z + 1
                        }
                        if (startsOk >= 250) return tokens
                    }
                }
            }
            p++
        }
        return null
    }

    /**
     * 在 names 之前回溯找 `kallsyms_offsets` + `kallsyms_relative_base`。
     * 不同厂商内核里这两段和 names 之间的距离不一样（6.6.89 上中间还夹了 300 KB 别的数据），
     * 所以只能靠结构特征定位：base 是页对齐内核 VA、offsets[0] == 0、整体单调。
     */
    private fun findOffsetsAndBase(
        buf: ByteBuffer,
        namesStart: Int,
        count: Int,
    ): Pair<Int, Long>? {
        val span = minOf(namesStart, 24 * 1024 * 1024)
        var off = namesStart - 8
        val limit = namesStart - span
        var checked = 0
        while (off >= limit && off >= 8) {
            val base = buf.getLong(off)
            if (plausibleBase(base)) {
                checked++
                // 老内核的 offsets 数组末尾和 relative_base 之间可能有 0~64 B 填充，
                // 所以不要假设正好紧贴，往前后各试几档。
                for (delta in 0..64 step 4) {
                    val oo = off - 4 * count - delta
                    if (oo < 0) break
                    if (buf.getInt(oo) != 0) continue
                    if (!looksMonotonic(buf, oo, count)) continue
                    val last = buf.getInt(oo + 4 * (count - 1)).toLong() and 0xFFFFFFFFL
                    if (last in 0x1000..0x4000_0000L) return oo to base
                }
            }
            off -= 8
        }
        return null
    }

    /** 抽样检查 offsets 升序（允许末尾出现负偏移）。 */
    private fun looksMonotonic(buf: ByteBuffer, off: Int, count: Int): Boolean {
        if (count < 16) return false
        val step = maxOf(1, count / 64)
        var prev = buf.getInt(off)
        var i = step
        while (i < count) {
            val v = buf.getInt(off + 4 * i)
            if (v < prev) return false
            prev = v
            i += step
        }
        return true
    }

    private fun markersMatch(positions: IntArray, markers: IntArray): Boolean {
        if (positions.size < markers.size) return false
        for (i in 0 until markers.size) if (positions[i] != markers[i]) return false
        return true
    }

    private fun plausibleBase(base: Long): Boolean {
        val u = base.toULong()
        return u >= 0xFFFFFF8000000000uL && (base and 0xFFF) == 0L
    }

    /** 结构自检：_text 应等于 base（旧布局）或至少落在 base 附近。 */
    private fun sanityOk(symbols: Map<String, Long>, base: Long): Boolean {
        val text = symbols["_text"] ?: symbols["_stext"] ?: return true
        return text == base || (text - base) in 0..0x200000
    }

    private fun buildSymbols(
        buf: ByteBuffer,
        image: ByteArray,
        tokens: Array<ByteArray>,
        namesStart: Int,
        count: Int,
        offsetsOff: Int,
        base: Long,
    ): Map<String, Long> {
        val symbols = HashMap<String, Long>(count * 2)
        var q = namesStart
        for (i in 0 until count) {
            val packedHdr = readRecordHeaderPacked(image, q)
            val nameAt = (packedHdr ushr 32).toInt()
            val len = (packedHdr and 0xFFFF_FFFFL).toInt()
            if (len <= 0 || nameAt + len > image.size) break
            q = nameAt
            val raw = ByteArray(len)
            System.arraycopy(image, q, raw, 0, len)
            q += len
            val name = decodeName(tokens, raw)
            if (name.length >= 2) {
                val off = buf.getInt(offsetsOff + 4 * i)
                val uoff = off.toUInt().toLong()
                val addr = if (uoff >= 0x80000000L) base - (0x100000000L - uoff) else base + uoff
                symbols.putIfAbsent(name.substring(1), addr)
            }
        }
        return symbols
    }

    // ---------------------------------------------------------------- 各阶段

    private fun findMarkers(buf: ByteBuffer, size: Int): List<Pair<Int, Int>> {
        val out = ArrayList<Pair<Int, Int>>()
        var o = 0
        while (o + 8 <= size) {
            if (buf.getInt(o) == 0 && buf.getInt(o + 4) > STEP_MIN) {
                var run = 1
                var prev = 0
                var p = o + 4
                while (p + 4 <= size && run < MAX_MARKERS) {
                    val v = buf.getInt(p)
                    val d = v - prev
                    if (d <= STEP_MIN || d > STEP_MAX) break
                    run++
                    prev = v
                    p += 4
                }
                if (run >= MIN_MARKERS) {
                    out.add(o to run)
                    o = p
                    continue
                }
            }
            o += 4
        }
        return out
    }

    /** 256 个 NUL 结尾的可打印 token；返回 tokens 与 table 结束位置。 */
    private fun parseTokens(img: ByteArray, start: Int): Pair<Array<ByteArray>, Int>? {
        if (start <= 0 || start >= img.size) return null
        val tokens = Array(256) { ByteArray(0) }
        var p = start
        for (i in 0 until 256) {
            var q = p
            val limit = minOf(p + 512, img.size)
            while (q < limit && img[q] != 0.toByte()) q++
            if (q >= limit) return null
            val tok = img.copyOfRange(p, q)
            for (b in tok) {
                val c = b.toInt() and 0xFF
                if (c < 0x20 || c > 0x7E) return null
            }
            tokens[i] = tok
            p = q + 1
        }
        return tokens to p
    }

    private fun findTokenIndex(buf: ByteBuffer, tableEnd: Int): Int? {
        for (delta in 0..32) {
            val cand = tableEnd + delta
            if (cand + 512 > buf.capacity()) continue
            if (buf.getShort(cand) != 0.toShort()) continue
            var prev = -1
            var ok = true
            for (i in 0 until 256) {
                val v = buf.getShort(cand + 2 * i).toInt() and 0xFFFF
                if (v <= prev || v > 8192) { ok = false; break }
                prev = v
            }
            if (ok) return cand
        }
        return null
    }

    /**
     * names 起点：窗口里找「第一条记录解出来像标识符」，再从该点走 256 条，
     * 位置必须正好等于 markers[1]（markers 记的是记录起点）。
     */
    /**
     * names 起点：窗口里枚举所有"记录解出来像标识符"的候选，逐个做**完整** markers 比对，
     * 只有唯一解才接受。
     *
     * 旧实现只校验"走 256 条 == markers[1]"这一条弱条件：伪起点（偏前若干字节）也能通过，
     * 6.6.66 的 108,525 条符号表就是这样被拒的（伪记录 r__ksymtab_… 恰好满足该条件）。
     */
    private fun findNamesStart(
        buf: ByteBuffer,
        img: ByteArray,
        tokens: Array<ByteArray>,
        markersOff: Int,
        markers: IntArray,
        onProgress: (String) -> Unit,
    ): Int? {
        val marker1 = if (markers.size > 1) markers[1] else return null
        val solutions = ArrayList<Int>(2)
        var weak = 0
        val from = maxOf(0, markersOff - NAME_WINDOW)
        var p = from
        var lastBeat = from
        while (p < markersOff) {
            /* 8 MB 窗口逐字节扫，必须零分配：以前每个位置都 copyOfRange + 建 StringBuilder，
             * 在手机上把解析拖到几分钟。当前实现连 (偏移,长度) 都打包进 Long（readRecordHeaderPacked），
             * 只有真正的弱候选（通常个位数）才会走完整走表验证。 */
            if (p - lastBeat >= 0x100000) {
                lastBeat = p
                onProgress("names 起点：已扫描 " + ((p - from) / 1024) + " KB / " + ((markersOff - from) / 1024) + " KB")
            }
            val packed = readRecordHeaderPacked(img, p)
            val len = (packed and 0xFFFF_FFFFL).toInt()
            val nameAt = (packed ushr 32).toInt()
            if (len in 1..64 && nameAt + len <= markersOff && looksLikeSymbol(tokens, img, nameAt, len)) {
                    var q = p
                    var ok = true
                    for (i in 0 until 256) {
                        val hp = readRecordHeaderPacked(img, q)
                        val hLen = (hp and 0xFFFF_FFFFL).toInt()
                        val hAt = (hp ushr 32).toInt()
                        if (hLen !in 1..512 || hAt + hLen >= img.size) { ok = false; break }
                        q = hAt + hLen
                    }
                    if (ok && q - p == marker1) {
                        weak++
                        val walked = walkNames(buf, p, markersOff, markers.size)
                        if (walked.first > 0 && markersMatch(walked.second, markers)) solutions.add(p)
                    }
            }
            p++
        }
        if (solutions.size == 1) {
            onProgress("names 起点：弱候选 " + weak + " 个，唯一完整解 0x" + solutions[0].toString(16))
            return solutions[0]
        }
        onProgress(
            "names 起点：弱候选 " + weak + " 个，完整解 " + solutions.size + " 个" +
                if (solutions.size > 1) "（歧义，拒绝）" else "（无法定位）",
        )
        return null
    }

    /** 不解码整串、不分配内存地判断"这条记录像不像符号名"（与 IDENT 等价的前两位判定）。 */
    private fun looksLikeSymbol(tokens: Array<ByteArray>, img: ByteArray, nameAt: Int, len: Int): Boolean {
        if (len < 1) return false
        val t0 = tokens[img[nameAt].toInt() and 0xFF]
        if (t0.isEmpty()) return false
        val c0 = (t0[0].toInt() and 0xFF).toChar()
        if (!(c0.isLetter() || c0 == '_' || c0 == '.' || c0 == '$')) return false
        val c1 = if (t0.size >= 2) {
            (t0[1].toInt() and 0xFF).toChar()
        } else if (len >= 2) {
            val t1 = tokens[img[nameAt + 1].toInt() and 0xFF]
            if (t1.isEmpty()) return false
            (t1[0].toInt() and 0xFF).toChar()
        } else {
            return false
        }
        return c1.isLetterOrDigit() || c1 == '_' || c1 == '.' || c1 == '$'
    }

    /** 返回 (记录数, 每第 256 条记录的起始偏移)。末尾允许 ≤4 字节对齐填充。 */
    private fun walkNames(buf: ByteBuffer, start: Int, markersOff: Int, mCount: Int): Pair<Int, IntArray> {
        val positions = IntArray(mCount) { -1 }
        var q = start
        var count = 0
        while (q < markersOff && q + 2 < buf.capacity()) {
            val hdr = readRecordHeader(buf, q)
            val len = hdr.second
            if (len !in 1..512) {
                // 末尾允许 ≤8 字节对齐填充（6.6.89 上是 5 字节）
                if (markersOff - q <= 8) break
                return -1 to positions
            }
            if (count % 256 == 0 && count / 256 < mCount) positions[count / 256] = q - start
            q = hdr.first + len
            count++
        }
        return count to positions
    }

    /** 记录头：byte len，若最高位则再读一字节拼成 14 位长度。返回 (名字起点, 长度)。 */
    private fun readRecordHeader(buf: ByteBuffer, q: Int): Pair<Int, Int> {
        var pos = q
        var len = buf.get(pos).toInt() and 0xFF
        pos++
        if (len and 0x80 != 0) {
            len = (len and 0x7F) or ((buf.get(pos).toInt() and 0xFF) shl 7)
            pos++
        }
        return pos to len
    }

    /**
     * 零分配版：high32 = 名字起始偏移，low32 = 长度。
     * 热循环里每个字节都会调用，返回 Pair 会造成每字节一次分配（8 MB 窗口 = 800 万次），
     * 在手机上直接吃掉几十毫秒 GC。
     */
    private fun readRecordHeaderPacked(img: ByteArray, q: Int): Long {
        var pos = q
        var len = img[pos].toInt() and 0xFF
        pos++
        if (len and 0x80 != 0) {
            len = (len and 0x7F) or ((img[pos].toInt() and 0xFF) shl 7)
            pos++
        }
        return (pos.toLong() shl 32) or (len.toLong() and 0xFFFF_FFFFL)
    }

    private fun decodeName(tokens: Array<ByteArray>, raw: ByteArray): String {
        val sb = StringBuilder(raw.size * 4)
        for (b in raw) {
            val t = tokens[b.toInt() and 0xFF]
            for (x in t) sb.append((x.toInt() and 0xFF).toChar())
        }
        return sb.toString()
    }

    private fun hex(v: Long) = "0x" + java.lang.Long.toHexString(v)
}
