package roro.stellar.yuehong.uhidroot.calib

/**
 * 最小 BTF 读取器（Kotlin 版）。
 *
 * 与 tools/gen-config.py 里那份 Python 实现一一对应：同样的 kind 变长规则、
 * 同样的 BFS 成员查找（真实内核里 k_itimer.it 是匿名 union，必须下探）。
 * 数据源是 boot.img 内核段里内嵌的 .BTF 节（设备上的 /sys/kernel/btf/vmlinux 对 shell 不可读）。
 */
class Btf private constructor(private val raw: ByteArray) {

    data class Member(val name: String, val typeId: Int, val byteOffset: Int)

    data class Type(
        val id: Int,
        val name: String,
        val kind: Int,
        val size: Int,
        val members: List<Member>,
    )

    val types = ArrayList<Type>()

    /** struct/union 名字 → 类型；vmlinux 十万级类型时按名字查不再线性扫。 */
    private lateinit var structsByName: Map<String, Type>

    companion object {
        private const val MAGIC = 0xEB9F

        fun parse(raw: ByteArray): Btf {
            val btf = Btf(raw)
            btf.read()
            return btf
        }


    }

    private fun read() {
        require(raw.size > 24) { "BTF 太小" }
        require(raw.u16le(0) == MAGIC) { "不是 BTF（magic=${raw.u16le(0)}）" }
        val hdrLen = raw.u32le(4)
        val typeOff = raw.u32le(8)
        val typeLen = raw.u32le(12)
        val strOff = raw.u32le(16)
        val strLen = raw.u32le(20)

        val typesStart = hdrLen + typeOff
        val typesEnd = typesStart + typeLen
        val strStart = hdrLen + strOff
        val strEnd = minOf(strStart + strLen, raw.size)
        require(typesEnd <= raw.size) { "BTF 类型区越界" }

        fun name(off: Int): String {
            if (off == 0) return ""
            var i = strStart + off
            if (i < 0 || i >= strEnd) return ""
            val sb = StringBuilder()
            while (i < strEnd && raw[i] != 0.toByte()) {
                sb.append((raw[i].toInt() and 0xFF).toChar())
                i++
            }
            return sb.toString()
        }

        var off = typesStart
        var id = 1
        val result = ArrayList<Type>()
        while (off + 12 <= typesEnd) {
            val nameOff = raw.u32le(off)
            val info = raw.u32le(off + 4)
            val sizeOrType = raw.u32le(off + 8)
            off += 12
            val kind = (info ushr 24) and 0x1F
            val vlen = info and 0xFFFF
            val kflag = (info ushr 31) and 1

            val members = ArrayList<Member>()
            when (kind) {
                4, 5 -> {                       // struct / union
                    for (m in 0 until vlen) {
                        if (off + 12 > typesEnd) break
                        val mo = raw.u32le(off)
                        val mt = raw.u32le(off + 4)
                        val mof = raw.u32le(off + 8)
                        off += 12
                        val bitOff = if (kflag == 1) mof and 0xFFFFFF else mof
                        members.add(Member(name(mo), mt, bitOff / 8))
                    }
                }
                6, 13 -> off += vlen * 8   // enum / func_proto
                15, 19 -> off += vlen * 12 // datasec / enum64
                1 -> off += 4              // int
                3 -> off += 12             // array
                14 -> off += 4             // var
                17 -> off += 4             // decl_tag
                else -> Unit               // ptr/fwd/typedef/volatile/const/...
            }
            result.add(Type(id, name(nameOff), kind, sizeOrType, members))
            id++
        }
        types.addAll(result)
        structsByName = result.asSequence()
            .filter { it.kind == 4 || it.kind == 5 }
            .associateBy { it.name }
    }

    /** id 是 1 起连续分配的，直接按下标取，别线性扫（vmlinux 有十万级类型）。 */
    private fun typeById(id: Int): Type? = types.getOrNull(id - 1)

    fun struct(name: String): Type? = structsByName[name]

    /**
     * 按名字取成员字节偏移。BFS 逐层下探（最浅命中优先），
     * 这样 k_itimer → it(匿名 union) → cpu → node 能取到 0x78。
     */
    fun memberOffset(structName: String, member: String): Int? {
        val root = struct(structName) ?: return null
        var frontier = listOf(root.id to 0)
        val seen = HashSet<Int>()
        repeat(6) {
            val next = ArrayList<Pair<Int, Int>>()
            for ((tid, base) in frontier) {
                if (!seen.add(tid)) continue
                val t = typeById(tid) ?: continue
                if (t.kind != 4 && t.kind != 5) continue
                for (m in t.members) {
                    val off = base + m.byteOffset
                    if (m.name == member) return off
                    next.add(m.typeId to off)
                }
            }
            frontier = next
            if (frontier.isEmpty()) return null
        }
        return null
    }

    fun sizeOf(structName: String): Int? = struct(structName)?.size

    // ---- 9.419：给「按类型找成员」用的公开入口 -------------------------------
    // 标定器要重算 uhid_device 的几何（waitq / outq / work_struct.func），
    // 只能靠类型而不是靠名字：内核里那些成员名字在 6.6→6.12 之间改过。

    fun type(id: Int): Type? = typeById(id)

    /** 去掉 typedef / const / volatile / restrict / type_tag 这几层壳。 */
    fun strip(id: Int): Type? {
        var t = typeById(id) ?: return null
        var n = 0
        while (n++ < 8) {
            val k = t.kind
            val next = if (k == 8 || k == 9 || k == 10 || k == 11 || k == 18) typeById(t.size) else null
            if (next == null) return t
            t = next
        }
        return t
    }

    /** strip 之后再解一层指针/数组，拿到「指向的那个结构体」的名字。 */
    fun pointedName(id: Int): String {
        val t = strip(id) ?: return ""
        if (t.kind == 2) return strip(t.size)?.name ?: ""
        return ""
    }
}
