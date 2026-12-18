package ru.zguard.app

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject

data class SavedProfile(
    val name: String,
    val endpoint: String,
    val port: Int,
    val transport: String,
    val link: String,
    val listsUrl: String
)

data class AIConfig(
    val enabled: Boolean = false,
    val useCloudSync: Boolean = true,
    val provider: String = "openrouter",
    val apiKey: String = "",
    val baseUrl: String = "https://openrouter.ai/api/v1",
    val model: String = "anthropic/claude-3.5-sonnet",
    val systemPromptTails: String = DEFAULT_TAILS_PROMPT,
    val systemPromptDpi: String = DEFAULT_DPI_PROMPT,
    val systemPromptRoutes: String = DEFAULT_ROUTES_PROMPT,
    val systemPromptDoctor: String = DEFAULT_DOCTOR_PROMPT
) {
    companion object {
        const val DEFAULT_TAILS_PROMPT = "Ты эксперт по обходу DPI в России. Дана ссылка zguard:// с endpoint и настройками. Верни JSON: {\"domains\": [\"domain.com\", ...], \"action\": \"vpn|direct\"} для хвостов (поддоменов CDN/API), которые нужно пустить через VPN или напрямую. Только чистые домены без CDN. Не более 50 доменов."
        const val DEFAULT_DPI_PROMPT = "Ты эксперт по DPI-обходу. Даны логи DPI-блокировок и SNI. Верни JSON: {\"strategy\": \"fragment|tamper|fake|obfs\", \"params\": {...}} для обхода. Учитывай: ICMP CGNAT / UDP wgobfs транспорт, Fake-IP режим."
        const val DEFAULT_ROUTES_PROMPT = "Ты эксперт по маршрутизации трафика. Даны списки доменов (VPN, Direct, Smart DNS) и подсети. Верни JSON: {\"vpn_domains\": [...], \"direct_domains\": [...], \"smart_domains\": [...], \"subnets\": [...]} оптимальные правила для РФ: банки/гос/игры — напрямую, блокировки — через VPN."
        const val DEFAULT_DOCTOR_PROMPT = "Ты сетевой диагност. Даны: телефон (OS, carrier, signal), туннель (state, ping, rx/tx, transport), логи (последние 200 строк), списки (counts). Верни JSON: {\"root_cause\": \"...\", \"severity\": \"low|medium|high|critical\", \"actions\": [\"...\", ...], \"explanation\": \"...\"} — кратко, по делу, без воды."

        fun fromJson(json: JSONObject?): AIConfig {
            if (json == null) return AIConfig()
            return AIConfig(
                enabled = json.optBoolean("enabled", false),
                useCloudSync = json.optBoolean("useCloudSync", true),
                provider = json.optString("provider", "openrouter"),
                apiKey = json.optString("apiKey", ""),
                baseUrl = json.optString("baseUrl", "https://openrouter.ai/api/v1"),
                model = json.optString("model", "anthropic/claude-3.5-sonnet"),
                systemPromptTails = json.optString("systemPromptTails", DEFAULT_TAILS_PROMPT),
                systemPromptDpi = json.optString("systemPromptDpi", DEFAULT_DPI_PROMPT),
                systemPromptRoutes = json.optString("systemPromptRoutes", DEFAULT_ROUTES_PROMPT),
                systemPromptDoctor = json.optString("systemPromptDoctor", DEFAULT_DOCTOR_PROMPT)
            )
        }
    }

    fun toJson(): JSONObject = JSONObject().apply {
        put("enabled", enabled)
        put("useCloudSync", useCloudSync)
        put("provider", provider)
        put("apiKey", apiKey)
        put("baseUrl", baseUrl)
        put("model", model)
        put("systemPromptTails", systemPromptTails)
        put("systemPromptDpi", systemPromptDpi)
        put("systemPromptRoutes", systemPromptRoutes)
        put("systemPromptDoctor", systemPromptDoctor)
    }
}

class ZGuardPrefs(ctx: Context) {
    private val sp = ctx.getSharedPreferences("zguard_prefs", Context.MODE_PRIVATE)

    companion object {
        val DEFAULT_TG_DC_SUBNETS = listOf(
            "149.154.160.0/20",
            "91.108.4.0/22",
            "91.108.8.0/22",
            "91.108.12.0/22",
            "91.108.16.0/22",
            "91.108.56.0/22",
            "66.22.192.0/18",
            "162.159.128.0/17"
        )
    }

    var activeLink: String
        get() = sp.getString("link", "").orEmpty()
        set(v) = sp.edit().putString("link", v.trim()).apply()

    var routingMode: String
        get() = sp.getString("routing_mode", "electrovelik").orEmpty().ifBlank { "electrovelik" }
        set(v) = sp.edit().putString("routing_mode", if (v == "full") "full" else "electrovelik").apply()

    var transportOverride: String
        get() = sp.getString("transport_override", "").orEmpty()
        set(v) = sp.edit().putString("transport_override", v).apply()

    var cloudSync: Boolean
        get() = sp.getBoolean("cloud_sync", true)
        set(v) = sp.edit().putBoolean("cloud_sync", v).apply()

    /** Автообучение: прямой probe-релей (198.19.x.x) + ведение autohostlist.txt. */
    var autohostlistEnabled: Boolean
        get() = sp.getBoolean("autohostlist_enabled", true)
        set(v) = sp.edit().putBoolean("autohostlist_enabled", v).apply()

    var vpnDns: String
        get() = sp.getString("vpn_dns", "1.1.1.1").orEmpty().ifBlank { "1.1.1.1" }
        set(v) = sp.edit().putString("vpn_dns", v.trim().ifBlank { "1.1.1.1" }).apply()

    var smartDns: String
        get() = sp.getString("smart_dns", "").orEmpty()
        set(v) = sp.edit().putString("smart_dns", v.trim()).apply()

    var customVpnDomains: String
        get() = sp.getString("custom_vpn", "").orEmpty()
        set(v) = sp.edit().putString("custom_vpn", v).apply()

    var customDirectDomains: String
        get() = sp.getString("custom_direct", "").orEmpty()
        set(v) = sp.edit().putString("custom_direct", v).apply()

    var subnetsText: String
        get() = sp.getString("subnets_text", DEFAULT_TG_DC_SUBNETS.joinToString("\n")).orEmpty()
        set(v) = sp.edit().putString("subnets_text", v).apply()

    var appSplitMode: String
        get() = sp.getString("app_split_mode", "exclude").orEmpty().ifBlank { "exclude" }
        set(v) = sp.edit().putString("app_split_mode", if (v == "only") "only" else "exclude").apply()

    var appPackages: MutableSet<String>
        get() = sp.getStringSet("excluded", emptySet())?.toMutableSet() ?: mutableSetOf()
        set(v) = sp.edit().putStringSet("excluded", v).apply()

    var aiConfigJson: String
        get() = sp.getString("ai_config_json", "").orEmpty()
        set(v) = sp.edit().putString("ai_config_json", v).apply()

    fun getAIConfig(): AIConfig {
        val raw = aiConfigJson
        if (raw.isBlank()) return AIConfig()
        val obj = try { JSONObject(raw) } catch (_: Exception) { null }
        return AIConfig.fromJson(obj)
    }

    fun saveAIConfig(config: AIConfig) {
        aiConfigJson = config.toJson().toString()
    }

    fun getSavedProfiles(): List<SavedProfile> {
        val raw = sp.getString("profiles_json", "[]").orEmpty()
        val arr = try { JSONArray(raw) } catch (_: Exception) { JSONArray() }
        val out = mutableListOf<SavedProfile>()
        for (i in 0 until arr.length()) {
            val o = arr.optJSONObject(i) ?: continue
            val link = o.optString("link")
            if (link.isBlank()) continue
            out += SavedProfile(
                name = o.optString("name", "Z-Guard"),
                endpoint = o.optString("endpoint", ""),
                port = o.optInt("port", 51820),
                transport = o.optString("transport", "icmp_cgnat"),
                link = link,
                listsUrl = o.optString("lists_url", "")
            )
        }
        if (out.isEmpty() && activeLink.isNotBlank()) {
            val d = try { JSONObject(ZGuardNative.decodeProfile(activeLink)) } catch (_: Exception) { null }
            if (d != null && d.optBoolean("ok", false)) {
                val p = SavedProfile(
                    name = d.optString("name", "Z-Guard"),
                    endpoint = d.optString("endpoint", ""),
                    port = d.optInt("port", 51820),
                    transport = d.optString("transport", "icmp_cgnat"),
                    link = activeLink,
                    listsUrl = d.optString("lists_url", "")
                )
                saveProfile(p)
                return listOf(p)
            }
        }
        return out
    }

    fun saveProfile(p: SavedProfile) {
        val list = getSavedProfiles().filterNot { it.link == p.link }.toMutableList()
        list.add(0, p)
        val arr = JSONArray()
        for (item in list.take(12)) {
            arr.put(JSONObject().apply {
                put("name", item.name)
                put("endpoint", item.endpoint)
                put("port", item.port)
                put("transport", item.transport)
                put("link", item.link)
                put("lists_url", item.listsUrl)
            })
        }
        sp.edit().putString("profiles_json", arr.toString()).putString("link", p.link).apply()
    }

    fun removeProfile(link: String) {
        val list = getSavedProfiles().filterNot { it.link == link }
        val arr = JSONArray()
        for (item in list) {
            arr.put(JSONObject().apply {
                put("name", item.name)
                put("endpoint", item.endpoint)
                put("port", item.port)
                put("transport", item.transport)
                put("link", item.link)
                put("lists_url", item.listsUrl)
            })
        }
        val ed = sp.edit().putString("profiles_json", arr.toString())
        if (activeLink == link) {
            ed.putString("link", list.firstOrNull()?.link ?: "")
        }
        ed.apply()
    }

    fun allSubnets(synced: List<String>): List<Pair<String, Int>> {
        val raw = (subnetsText.lines() + synced)
            .map { it.trim().substringBefore('#').trim() }
            .filter { it.isNotEmpty() }
            .distinct()
        val out = mutableListOf<Pair<String, Int>>()
        for (line in raw) {
            val parsed = parseCidr(line) ?: continue
            out += parsed
        }
        return out
    }

    private fun parseCidr(cidr: String): Pair<String, Int>? {
        val s = cidr.trim()
        val parts = s.split('/')
        val ip = parts[0].trim()
        val octets = ip.split('.')
        if (octets.size != 4 || !octets.all { o -> o.toIntOrNull()?.let { it in 0..255 } == true }) {
            return null
        }
        val prefix = if (parts.size == 2) parts[1].trim().toIntOrNull() ?: return null else 32
        if (prefix !in 1..32) return null
        return ip to prefix
    }
}