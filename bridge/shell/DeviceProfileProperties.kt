package roro.stellar.yuehong.shell

import java.util.Locale

/** Standard identity and marketing labels are deliberately separate. Also used for USB targets. */
data class DeviceProfileProperties(
    val brand: DeviceBrandResolution,
    val modelName: String,
    val manufacturer: String,
    val marketName: String,
    val deviceName: String,
    val productName: String,
) {
    companion object {
        fun read(properties: Map<String, String>, fallback: Map<String, String> = emptyMap()): DeviceProfileProperties {
            fun clean(value: String?, limit: Int): String = value.orEmpty().trim().takeIf {
                it.isNotEmpty() && it.lowercase(Locale.ROOT) !in setOf("unknown", "n/a", "null", "none", "unavailable") &&
                    it.none { c -> c.code < 32 || c.code == 127 } && it.toByteArray(Charsets.UTF_8).size <= limit
            }.orEmpty()
            fun first(limit: Int, vararg names: String): String = names.firstNotNullOfOrNull {
                clean(properties[it], limit).takeIf(String::isNotBlank)
            }.orEmpty()
            fun standard(name: String, limit: Int = 128): String = first(limit,
                "ro.product.$name", "ro.product.odm.$name", "ro.product.vendor.$name",
                "ro.product.product.$name", "ro.product.system_ext.$name", "ro.product.system.$name",
            ).ifBlank { clean(fallback[name], limit) }
            val model = standard("model", 255)
            val marketing = first(255,
                "ro.product.marketname", "ro.product.market_name", "ro.product.odm.marketname",
                "ro.product.odm.market_name", "ro.product.vendor.marketname", "ro.product.vendor.market_name",
                "ro.vendor.product.marketname", "ro.vendor.product.market.name", "ro.product.system.marketname",
                "ro.config.marketing_name", "ro.vendor.oplus.market.name", "ro.oplus.market.name", "ro.vivo.market.name",
            )
            return DeviceProfileProperties(
                brand = DeviceBrandResolver.resolve(properties, marketing.ifBlank { model },
                    fallback["brand"].orEmpty(), fallback["manufacturer"].orEmpty()),
                modelName = model,
                manufacturer = standard("manufacturer"),
                marketName = marketing,
                deviceName = standard("device"),
                productName = standard("name"),
            )
        }
    }
}
