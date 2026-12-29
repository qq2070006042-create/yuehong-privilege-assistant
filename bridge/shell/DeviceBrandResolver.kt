package roro.stellar.yuehong.shell

import java.util.Locale

/** A brand is not the same thing as the company that manufactures the device. */
data class DeviceBrandResolution(val brandName: String, val reliable: Boolean, val reason: String)

/** Pure resolver shared by local getprop and USB target getprop. No Android process state is required. */
object DeviceBrandResolver {
    val brandProperties = listOf(
        "ro.product.brand", "ro.product.vendor.brand", "ro.product.odm.brand",
        "ro.product.product.brand", "ro.product.system.brand", "ro.product.system_ext.brand",
    )
    val manufacturerProperties = listOf(
        "ro.product.manufacturer", "ro.product.vendor.manufacturer", "ro.product.odm.manufacturer",
    )
    private val marketingProperties = listOf(
        "ro.product.marketname", "ro.product.market_name", "ro.product.vendor.marketname",
        "ro.product.vendor.market_name", "ro.vendor.product.marketname", "ro.vendor.product.market.name",
        "ro.product.odm.marketname", "ro.product.odm.market_name", "ro.product.system.marketname",
        "ro.config.marketing_name", "ro.vendor.oplus.market.name", "ro.oplus.market.name", "ro.vivo.market.name",
    )
    private val aliases = linkedMapOf(
        "oneplus" to "OnePlus", "一加" to "OnePlus", "oppo" to "OPPO", "realme" to "realme", "真我" to "realme",
        "vivo" to "vivo", "iqoo" to "iQOO", "xiaomi" to "Xiaomi", "小米" to "Xiaomi",
        "redmi" to "Redmi", "红米" to "Redmi", "poco" to "POCO", "blackshark" to "Black Shark", "black shark" to "Black Shark", "黑鲨" to "Black Shark",
        "samsung" to "Samsung", "三星" to "Samsung", "google" to "Google", "谷歌" to "Google",
        "huawei" to "HUAWEI", "华为" to "HUAWEI", "honor" to "HONOR", "荣耀" to "HONOR",
        "motorola" to "Motorola", "摩托罗拉" to "Motorola", "lenovo" to "Lenovo", "联想" to "Lenovo", "zuk" to "ZUK",
        "meizu" to "MEIZU", "魅族" to "MEIZU", "nubia" to "nubia", "努比亚" to "nubia",
        "redmagic" to "REDMAGIC", "red magic" to "REDMAGIC", "红魔" to "REDMAGIC", "zte" to "ZTE", "中兴" to "ZTE",
        "asus" to "ASUS", "华硕" to "ASUS", "rog" to "ROG", "sony" to "Sony", "索尼" to "Sony",
        "nothing" to "Nothing", "lg" to "LG", "lge" to "LG", "tecno" to "TECNO", "infinix" to "Infinix",
        "itel" to "itel", "nokia" to "Nokia", "诺基亚" to "Nokia", "hmd" to "HMD",
    )
    private val invalidValues = setOf("", "unknown", "n/a", "null", "none", "unavailable", "generic", "android", "aosp", "alps", "oplus", "bbk", "transsion")
    // Only for resolving evidence conflicts; these are NEVER aliases or recommendation keys.
    private val children = mapOf(
        "OPPO" to setOf("OnePlus", "realme"), "vivo" to setOf("iQOO"),
        "Xiaomi" to setOf("Redmi", "POCO", "Black Shark"), "Lenovo" to setOf("Motorola", "ZUK"),
        "ZTE" to setOf("nubia", "REDMAGIC"), "nubia" to setOf("REDMAGIC"), "ASUS" to setOf("ROG"),
    )

    fun clean(value: String?): String {
        val text = value.orEmpty().trim()
        return text.takeIf {
            it.lowercase(Locale.ROOT) !in invalidValues && it.none { c -> c.code < 32 || c.code == 127 } &&
                it.toByteArray(Charsets.UTF_8).size <= 128
        }.orEmpty()
    }

    fun canonicalName(value: String): String {
        val text = clean(value)
        return aliases[text.lowercase(Locale.ROOT)] ?: text
    }

    private fun related(a: String, b: String): Boolean = a == b ||
        b in children[a].orEmpty() || a in children[b].orEmpty()

    private fun modelBrand(value: String): String? {
        val text = value.trim().lowercase(Locale.ROOT)
        return aliases.entries.firstOrNull { (prefix, _) ->
            text.startsWith(prefix) && (text.length == prefix.length ||
                text[prefix.length].let { it.isWhitespace() || it.isDigit() || it == '-' || it == '_' })
        }?.value
    }

    fun resolve(
        properties: Map<String, String>,
        modelName: String = "",
        fallbackBrand: String = "",
        fallbackManufacturer: String = "",
    ): DeviceBrandResolution {
        fun values(names: List<String>) = names.map { canonicalName(properties[it].orEmpty()) }
            .filter(String::isNotBlank).distinctBy { it.lowercase(Locale.ROOT) }
        val brands = values(brandProperties)
        val hardwareBrands = values(listOf("ro.product.vendor.brand", "ro.product.odm.brand"))
        val manufacturers = values(manufacturerProperties)
        val hints = (marketingProperties.mapNotNull { modelBrand(properties[it].orEmpty()) } +
            listOfNotNull(modelBrand(modelName))).distinct()
        val display = brands.firstOrNull() ?: canonicalName(fallbackBrand).ifBlank { manufacturers.firstOrNull().orEmpty() }
        fun unresolved(reason: String) = DeviceBrandResolution(display, false, reason)
        fun resolved(brand: String, reason: String) = DeviceBrandResolution(brand, true, reason)

        if (hints.size > 1) return unresolved("conflicting marketing brand evidence")
        val hint = hints.singleOrNull()
        if (brands.size == 1) {
            val brand = brands.single()
            if (hint == null || hint == brand) return resolved(brand, "product brand properties agree")
            if (hint in children[brand].orEmpty()) return resolved(hint, "explicit sub-brand model name")
            return unresolved("product brand and marketing brand conflict")
        }
        if (brands.size > 1) {
            // A matching hardware partition plus an explicit marketing name can correct a spoofed generic brand.
            if (hint != null && hint in hardwareBrands && hardwareBrands.all { related(it, hint) }) {
                return resolved(hint, "hardware partition corroborates marketing brand")
            }
            val specific = brands.filter { candidate -> brands.all { it == candidate || candidate in children[it].orEmpty() } }
            if (specific.size == 1 && (hint == null || hint == specific.single())) {
                return resolved(specific.single(), "explicit product sub-brand")
            }
            if (hardwareBrands.size == 1 && hardwareBrands.single() in manufacturers &&
                (hint == null || hint == hardwareBrands.single())) {
                return resolved(hardwareBrands.single(), "hardware brand corroborated by manufacturer")
            }
            return unresolved("conflicting product brand properties")
        }
        if (hint != null && manufacturers.all { related(it, hint) }) {
            return resolved(hint, "explicit marketing brand")
        }
        val fallback = canonicalName(fallbackBrand)
        if (fallback.isNotBlank() && (hint == fallback || fallback in manufacturers)) {
            return resolved(fallback, "Build brand corroborated by native properties")
        }
        // Manufacturer-only fallbacks must be known and unambiguous, not a parent company with sub-brands.
        val maker = manufacturers.singleOrNull()
            ?: canonicalName(fallbackManufacturer).takeIf { manufacturers.isEmpty() }
        if (hint == null && maker != null && maker in aliases.values && maker !in children.keys &&
            (fallback.isBlank() || fallback == maker)) {
            return resolved(maker, "unambiguous known manufacturer fallback")
        }
        return unresolved("brand cannot be established without guessing")
    }
}
