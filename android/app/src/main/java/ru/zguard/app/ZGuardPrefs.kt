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