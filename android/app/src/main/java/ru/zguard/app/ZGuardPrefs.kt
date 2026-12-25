package ru.zguard.app

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import org.json.JSONArray
import org.json.JSONObject
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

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
    val hasApiKey: Boolean = false,
    val apiKeyMasked: String = "",
    val baseUrl: String = "https://openrouter.ai/api/v1",
    val model: String = "anthropic/claude-3.5-sonnet",
    val systemPromptTails: String = DEFAULT_TAILS_PROMPT,
    val systemPromptDpi: String = DEFAULT_DPI_PROMPT,
    val systemPromptRoutes: String = DEFAULT_ROUTES_PROMPT,
    val systemPromptDoctor: String = DEFAULT_DOCTOR_PROMPT,
    val clearApiKey: Boolean = false
) {
    companion object {
        const val DEFAULT_TAILS_PROMPT = "You are a precise domain classifier for Z-Guard split-tunneling. Return ONLY strict JSON: {\"service\": \"name\", \"verdict\": \"vpn\"|\"dpi\"|\"junk\", \"dependencies\": [\"api.example.com\"], \"reason\": \"brief reason\"}. Never include root CDNs (googleapis.com, cloudfront.net, cloudflare.com, akamai.net, fastly.net) or .ru domains. No markdown."
        const val DEFAULT_DPI_PROMPT = "You are a Z-Guard DPI strategist. Return ONLY strict JSON: {\"candidates\": [{\"label\": \"short name\", \"explanation\": \"why\", \"config\": \"--filter-tcp=443 --lua-desync=...\"}]}. No markdown."
        const val DEFAULT_ROUTES_PROMPT = "You are Z-Guard routing assistant. Return ONLY strict JSON: {\"explanation\": \"why\", \"vpn_add\": [...], \"direct_add\": [...], \"smart_add\": [...], \"apps_add\": [...], \"apps_remove\": [...]}. Keep .ru and games in direct unless asked. No markdown."
        const val DEFAULT_DOCTOR_PROMPT = "You are Z-Guard network diagnostician. Analyze sanitized JSON diagnostics and return ONLY strict JSON: {\"severity\": \"ok\"|\"warn\"|\"error\", \"summary\": \"one sentence\", \"root_cause\": \"cause or null\", \"actions\": [\"concrete step\"]}. No markdown."

        fun fromJson(json: JSONObject?): AIConfig {
            if (json == null) return AIConfig()
            val key = json.optString("apiKey", "")
            return AIConfig(
                enabled = json.optBoolean("enabled", false),
                useCloudSync = json.optBoolean("useCloudSync", true),
                provider = json.optString("provider", "openrouter"),
                apiKey = key,
                hasApiKey = json.optBoolean("hasApiKey", key.isNotBlank()),
                apiKeyMasked = json.optString("apiKeyMasked", ""),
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
        put("hasApiKey", hasApiKey)
        put("apiKeyMasked", apiKeyMasked)
        put("baseUrl", baseUrl)
        put("model", model)
        put("systemPromptTails", systemPromptTails)
        put("systemPromptDpi", systemPromptDpi)
        put("systemPromptRoutes", systemPromptRoutes)
        put("systemPromptDoctor", systemPromptDoctor)
        if (clearApiKey) put("clearApiKey", true)
    }
}

class ZGuardPrefs(ctx: Context) {
    private val sp = ctx.getSharedPreferences("zguard_prefs", Context.MODE_PRIVATE)

    private fun keystoreKey(): SecretKey? = synchronized(KEYSTORE_LOCK) {
        try {
            val alias = "zguard_prefs_aes256"
            val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
            (ks.getKey(alias, null) as? SecretKey) ?: run {
                val kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
                kg.init(
                    KeyGenParameterSpec.Builder(
                        alias,
                        KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
                    )
                        .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                        .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                        .setKeySize(256)
                        .build()
                )
                kg.generateKey()
            }
        } catch (_: Throwable) {
            null
        }
    }

    private fun encryptSecret(plain: String): String? {
        if (plain.isEmpty()) return ""
        return try {
            val key = keystoreKey() ?: return null
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, key)
            val iv = cipher.iv
            val ct = cipher.doFinal(plain.toByteArray(Charsets.UTF_8))
            val combined = ByteArray(iv.size + ct.size)
            System.arraycopy(iv, 0, combined, 0, iv.size)
            System.arraycopy(ct, 0, combined, iv.size, ct.size)
            "enc1:" + Base64.encodeToString(combined, Base64.NO_WRAP)
        } catch (_: Throwable) {
            null
        }
    }

    private fun decryptSecret(stored: String): String? {
        if (!stored.startsWith("enc1:")) return stored
        return try {
            val key = keystoreKey() ?: return null
            val combined = Base64.decode(stored.removePrefix("enc1:"), Base64.NO_WRAP)
            if (combined.size <= 12) return null
            val iv = combined.copyOfRange(0, 12)
            val ct = combined.copyOfRange(12, combined.size)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv))
            String(cipher.doFinal(ct), Charsets.UTF_8)
        } catch (_: Throwable) {
            null
        }
    }

    private fun getSecretOrNull(key: String): String? {
        val raw = sp.getString(key, null) ?: return ""
        return decryptSecret(raw)
    }

    private fun getSecret(key: String, default: String = ""): String {
        val raw = sp.getString(key, null) ?: return default
        return decryptSecret(raw) ?: default
    }

    private fun putSecret(key: String, value: String): Boolean {
        val enc = encryptSecret(value) ?: return false
        sp.edit().putString(key, enc).apply()
        return true
    }

    companion object {
        private val KEYSTORE_LOCK = Any()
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
        get() = getSecret("link", "")
        set(v) {
            putSecret("link", v.trim())
        }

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

    // Cloudflare WARP (Z-Guard Easy) preferences
    var warpMode: Boolean
        get() = sp.getBoolean("warp_mode", false)
        set(v) = sp.edit().putBoolean("warp_mode", v).apply()

    var warpProfileJson: String
        get() = getSecret("warp_profile_json", "")
        set(v) {
            putSecret("warp_profile_json", v.trim())
        }

    var warpEndpointOverride: String
        get() = sp.getString("warp_endpoint_override", "").orEmpty().trim()
        set(v) = sp.edit().putString("warp_endpoint_override", v.trim()).apply()

    var warpMtu: Int
        get() = sp.getInt("warp_mtu", 1280).coerceIn(1280, 1420)
        set(v) = sp.edit().putInt("warp_mtu", v.coerceIn(1280, 1420)).apply()

    var warpUseReserved: Boolean
        get() = sp.getBoolean("warp_use_reserved", true)
        set(v) = sp.edit().putBoolean("warp_use_reserved", v).apply()

    var warpNoiseMode: String
        get() = sp.getString("warp_noise_mode", "auto").orEmpty().trim().ifBlank { "auto" }
        set(v) {
            val clean = when (v.trim().lowercase()) {
                "quic", "dns", "stun", "junk", "off" -> v.trim().lowercase()
                else -> "auto"
            }
            sp.edit().putString("warp_noise_mode", clean).apply()
        }

    var warpLastWorkingNoise: String
        get() = sp.getString("warp_last_working_noise", "").orEmpty().trim()
        set(v) = sp.edit().putString("warp_last_working_noise", v.trim().lowercase()).apply()

    var warpSavedEndpoints: String
        get() = sp.getString("warp_saved_endpoints", "").orEmpty()
        set(v) = sp.edit().putString("warp_saved_endpoints", v.trim()).apply()

    fun savedWarpEndpointList(): List<String> = warpSavedEndpoints
        .lines()
        .map { it.trim() }
        .filter { it.isNotEmpty() }
        .distinct()
        .take(12)

    fun rememberWorkingWarpEndpoint(endpoint: String) {
        val ep = endpoint.trim()
        if (ep.isEmpty()) return
        val next = (listOf(ep) + savedWarpEndpointList().filterNot { it == ep }).take(12)
        warpSavedEndpoints = next.joinToString("\n")
    }

    var warpSmartDnsEnabled: Boolean
        get() = sp.getBoolean("warp_smart_dns_enabled", true)
        set(v) = sp.edit().putBoolean("warp_smart_dns_enabled", v).apply()

    var warpSmartDns: String
        get() = sp.getString("warp_smart_dns", "dns.comss.one").orEmpty().trim().ifBlank { "dns.comss.one" }
        set(v) = sp.edit().putString("warp_smart_dns", v.trim().ifBlank { "dns.comss.one" }).apply()

    var hideProfileDetails: Boolean
        get() = sp.getBoolean("hide_profile_details", true)
        set(v) = sp.edit().putBoolean("hide_profile_details", v).apply()

    var spaceMotionEnabled: Boolean
        get() = sp.getBoolean("space_motion_enabled", true)
        set(v) = sp.edit().putBoolean("space_motion_enabled", v).apply()

    var fontDelta: Int
        get() = sp.getInt("font_delta", 0).coerceIn(-1, 1)
        set(v) = sp.edit().putInt("font_delta", v.coerceIn(-1, 1)).apply()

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
        get() = getSecret("ai_config_json", "")
        set(v) {
            putSecret("ai_config_json", v)
        }

    fun getAIConfig(): AIConfig {
        val raw = aiConfigJson
        if (raw.isBlank()) return AIConfig()
        val obj = try { JSONObject(raw) } catch (_: Exception) { null }
        return AIConfig.fromJson(obj)
    }

    fun saveAIConfig(config: AIConfig) {
        aiConfigJson = config.toJson().toString()
        if (config.apiKey.isNotBlank()) {
            saveProviderAiKey(config.provider, config.apiKey)
        }
    }

    fun getProviderAiKey(provider: String): String {
        val raw = getSecret("ai_provider_keys_json", "{}")
        val obj = try { JSONObject(raw) } catch (_: Exception) { JSONObject() }
        return obj.optString(provider.lowercase(), "")
    }

    fun saveProviderAiKey(provider: String, key: String) {
        val p = provider.lowercase()
        val raw = getSecretOrNull("ai_provider_keys_json") ?: return
        val obj = try { JSONObject(raw.ifBlank { "{}" }) } catch (_: Exception) { JSONObject() }
        if (key.isBlank()) {
            obj.remove(p)
        } else {
            obj.put(p, key.trim())
        }
        putSecret("ai_provider_keys_json", obj.toString())
    }

    private fun getSavedProfilesOrNull(): List<SavedProfile>? {
        val raw = getSecretOrNull("profiles_json") ?: return null
        val arr = try { JSONArray(raw.ifBlank { "[]" }) } catch (_: Exception) { JSONArray() }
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
            val d = try { JSONObject(ZGuardNative.decodeProfile(activeLink).orEmpty()) } catch (_: Exception) { null }
            if (d != null && d.optBoolean("ok", false)) {
                val p = SavedProfile(
                    name = d.optString("name", "Z-Guard"),
                    endpoint = d.optString("endpoint", ""),
                    port = d.optInt("port", 51820),
                    transport = d.optString("transport", "icmp_cgnat"),
                    link = activeLink,
                    listsUrl = d.optString("lists_url", "")
                )
                val migrated = JSONArray().put(JSONObject().apply {
                    put("name", p.name)
                    put("endpoint", p.endpoint)
                    put("port", p.port)
                    put("transport", p.transport)
                    put("link", p.link)
                    put("lists_url", p.listsUrl)
                })
                val encList = encryptSecret(migrated.toString())
                val encLink = encryptSecret(p.link)
                if (encList != null && encLink != null) {
                    sp.edit()
                        .putString("profiles_json", encList)
                        .putString("link", encLink)
                        .apply()
                }
                return listOf(p)
            }
        }
        return out
    }

    fun getSavedProfiles(): List<SavedProfile> = getSavedProfilesOrNull() ?: emptyList()

    fun saveProfile(p: SavedProfile) {
        val current = getSavedProfilesOrNull() ?: return
        val list = current.filterNot { it.link == p.link }.toMutableList()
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
        val encList = encryptSecret(arr.toString()) ?: return
        val encLink = encryptSecret(p.link) ?: return
        sp.edit()
            .putString("profiles_json", encList)
            .putString("link", encLink)
            .apply()
    }

    fun removeProfile(link: String) {
        val current = getSavedProfilesOrNull() ?: return
        val list = current.filterNot { it.link == link }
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
        val encList = encryptSecret(arr.toString()) ?: return
        val ed = sp.edit().putString("profiles_json", encList)
        val curLink = getSecretOrNull("link")
        if (curLink == link) {
            val encNext = encryptSecret(list.firstOrNull()?.link ?: "") ?: return
            ed.putString("link", encNext)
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
        if (parts.size > 2) return null
        val ip = parts[0].trim()
        val octets = ip.split('.')
        if (octets.size != 4) return null
        val vals = octets.map { o -> o.toIntOrNull() ?: return null }
        if (vals.any { it !in 0..255 }) return null
        val prefix = if (parts.size == 2) parts[1].trim().toIntOrNull() ?: return null else 32
        if (prefix !in 8..32) return null

        val ipU = ((vals[0].toLong() shl 24) or (vals[1].toLong() shl 16) or (vals[2].toLong() shl 8) or vals[3].toLong()) and 0xFFFF_FFFFL
        val mask = (0xFFFF_FFFFL shl (32 - prefix)) and 0xFFFF_FFFFL
        val start = ipU and mask
        val end = start or (mask xor 0xFFFF_FFFFL)

        // Reject any CIDR overlapping private, loopback, CGNAT, link-local, or reserved ranges.
        val reserved = listOf(
            0x0000_0000L to 8,  // 0.0.0.0/8
            0x0A00_0000L to 8,  // 10.0.0.0/8
            0x6440_0000L to 10, // 100.64.0.0/10
            0x7F00_0000L to 8,  // 127.0.0.0/8
            0xA9FE_0000L to 16, // 169.254.0.0/16
            0xAC10_0000L to 12, // 172.16.0.0/12
            0xC0A8_0000L to 16, // 192.168.0.0/16
            0xE000_0000L to 4,  // 224.0.0.0/4
            0xF000_0000L to 4   // 240.0.0.0/4
        )
        for ((rBase, rPref) in reserved) {
            val rMask = (0xFFFF_FFFFL shl (32 - rPref)) and 0xFFFF_FFFFL
            val rStart = rBase and rMask
            val rEnd = rStart or (rMask xor 0xFFFF_FFFFL)
            if (start <= rEnd && rStart <= end) return null
        }

        val netIp = "${(start shr 24) and 0xFF}.${(start shr 16) and 0xFF}.${(start shr 8) and 0xFF}.${start and 0xFF}"
        return netIp to prefix
    }
}