package dev.leshiy.data

/**
 * Curated preset of major Russian Android applications (banks, government portals, marketplaces,
 * delivery, maps, messengers, and telecoms) for one-tap per-app split-tunnel exclusion.
 *
 * Starting in 2026, 30+ major Russian apps inspect Android's active network capabilities
 * (`TRANSPORT_VPN` / `tun0`) and report VPN exit IPs, leading to targeted `/32` VPS bans and
 * broken banking/gov flows. Excluding these apps via `VpnService.Builder.addDisallowedApplication`
 * keeps their sockets off `tun0` entirely so they reach domestic services directly and cannot
 * observe or fingerprint the tunnel's exit IP.
 */
object RuPresetApps {

    enum class Category {
        BANKS,
        GOV,
        MARKETPLACES_AND_LOCAL,
        SOCIAL_AND_TELECOM,
    }

    data class Entry(val packageId: String, val category: Category)

    private val PACKAGE_ID_REGEX = Regex("^[a-zA-Z][a-zA-Z0-9_]*(\\.[a-zA-Z][a-zA-Z0-9_]*)+$")

    val entries: List<Entry> = listOf(
        // Banks & domestic payment apps
        Entry("ru.sberbankmobile", Category.BANKS),                      // СберБанк Онлайн
        Entry("com.idamob.tinkoff.android", Category.BANKS),             // Т-Банк
        Entry("ru.alfabank.mobile.android", Category.BANKS),             // Альфа-Банк
        Entry("ru.vtb24.mobilebanking.android", Category.BANKS),         // ВТБ Онлайн
        Entry("ru.gazprombank.android.mobilebank.app", Category.BANKS),  // Газпромбанк
        Entry("ru.raiffeisennews", Category.BANKS),                      // Райффайзен Банк
        Entry("ru.sovcomcard.halva.v1", Category.BANKS),                 // Совкомбанк / Халва
        Entry("ru.ozon.fintech.finance", Category.BANKS),                // Ozon Банк
        Entry("ru.nspk.mirpay", Category.BANKS),                         // Mir Pay
        Entry("ru.nspk.sbpay", Category.BANKS),                          // СБПэй

        // Government & state services
        Entry("ru.rostel", Category.GOV),                                // Госуслуги
        Entry("ru.gosuslugi.auto", Category.GOV),                        // Госуслуги Авто
        Entry("ru.gosuslugi.goskey", Category.GOV),                      // Госключ
        Entry("ru.fns.lkfl", Category.GOV),                              // Налоги ФЛ (ФНС)
        Entry("ru.sitesoft.fssp", Category.GOV),                         // ФССП (официальное)
        Entry("ru.mos.app", Category.GOV),                               // Моя Москва / Мос.ру

        // Marketplaces, delivery, taxi, maps & retail
        Entry("ru.ozon.app.android", Category.MARKETPLACES_AND_LOCAL),       // Ozon
        Entry("com.wildberries.ru", Category.MARKETPLACES_AND_LOCAL),        // Wildberries
        Entry("com.avito.android", Category.MARKETPLACES_AND_LOCAL),         // Avito
        Entry("ru.yandex.taxi", Category.MARKETPLACES_AND_LOCAL),            // Яндекс Go
        Entry("ru.beru.android", Category.MARKETPLACES_AND_LOCAL),           // Яндекс Маркет
        Entry("ru.yandex.yandexmaps", Category.MARKETPLACES_AND_LOCAL),      // Яндекс Карты
        Entry("ru.yandex.yandexnavi", Category.MARKETPLACES_AND_LOCAL),      // Яндекс Навигатор
        Entry("ru.foodfox.client", Category.MARKETPLACES_AND_LOCAL),         // Яндекс Еда
        Entry("ru.yandex.music", Category.MARKETPLACES_AND_LOCAL),           // Яндекс Музыка
        Entry("com.yandex.browser", Category.MARKETPLACES_AND_LOCAL),        // Яндекс Браузер
        Entry("ru.dublgis.dgismobile", Category.MARKETPLACES_AND_LOCAL),     // 2ГИС
        Entry("ru.vkusvill", Category.MARKETPLACES_AND_LOCAL),               // ВкусВилл
        Entry("ru.pyaterochka.app.browser", Category.MARKETPLACES_AND_LOCAL),// Пятёрочка
        Entry("ru.tander.magnit", Category.MARKETPLACES_AND_LOCAL),          // Магнит

        // Messengers, social media, domestic ecosystem, transport & carriers
        Entry("com.vkontakte.android", Category.SOCIAL_AND_TELECOM),               // VK
        Entry("com.vk.vkvideo", Category.SOCIAL_AND_TELECOM),                      // VK Видео
        Entry("ru.oneme.app", Category.SOCIAL_AND_TELECOM),                        // MAX
        Entry("ru.ok.android", Category.SOCIAL_AND_TELECOM),                       // Одноклассники
        Entry("ru.rutube.app", Category.SOCIAL_AND_TELECOM),                       // RuTube
        Entry("ru.vk.store", Category.SOCIAL_AND_TELECOM),                         // RuStore
        Entry("ru.kinopoisk", Category.SOCIAL_AND_TELECOM),                        // Кинопоиск
        Entry("com.octopod.russianpost.client.android", Category.SOCIAL_AND_TELECOM), // Почта России
        Entry("ru.rzd.pass", Category.SOCIAL_AND_TELECOM),                         // РЖД Пассажирам
        Entry("ru.mts.mymts", Category.SOCIAL_AND_TELECOM),                        // Мой МТС
        Entry("ru.megafon.mlk", Category.SOCIAL_AND_TELECOM),                      // МегаФон
        Entry("ru.beeline.services", Category.SOCIAL_AND_TELECOM),                 // Билайн
        Entry("ru.tele2.mytele2", Category.SOCIAL_AND_TELECOM),                    // T2 / Tele2
    )

    val byCategory: Map<Category, List<String>> =
        entries.groupBy({ it.category }, { it.packageId })

    val allPackages: Set<String> =
        entries.mapTo(LinkedHashSet(entries.size)) { it.packageId }

    /** True when [pkg] has a syntactically valid Android package ID (at least two dot-separated identifiers). */
    fun isValidPackageId(pkg: String): Boolean = PACKAGE_ID_REGEX.matches(pkg)

    /**
     * Softly merge Russian anti-ban preset apps into [existing] exclusions for [PerAppMode.EXCLUDE].
     *
     * Existing user exclusions are always preserved. When [installedPackages] is provided, only
     * preset packages actually present on the device are added; when null, the entire preset is
     * merged (safe because [perAppPlan] ignores uninstalled packages at `establish()` time).
     * Pure and idempotent.
     */
    fun mergeIntoExclusions(
        existing: Set<String>,
        installedPackages: Set<String>? = null,
    ): Set<String> {
        val out = LinkedHashSet(existing)
        if (installedPackages == null) {
            out.addAll(allPackages)
        } else {
            for (pkg in allPackages) {
                if (pkg in installedPackages) out.add(pkg)
            }
        }
        return out
    }
}
