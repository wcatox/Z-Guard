package ru.zguard.app

import android.content.res.ColorStateList
import android.graphics.Color
import android.graphics.Typeface
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.widget.CheckBox
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import org.json.JSONObject

/**
 * Monochrome 3-tab Routing bottom sheet content: Overview | Lists | DNS.
 * Preserves all real CloudSync, autohostlist, custom domains, CIDR, and DNS functionality.
 */
internal fun MainActivity.buildRoutingTab(): LinearLayout {
    val wrap = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }

    // === Sub-tab 0: Обзор ===
    val overviewScroll = ScrollView(this)
    val ov = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        setPadding(dp(18), dp(12), dp(18), dp(26))
    }
    overviewScroll.addView(ov)

    val syncCard = cardLayout()
    cloudSyncCheck = CheckBox(this).apply {
        text = "Автосинхронизация с панели (/sub/<token>)"
        textSize = sp(12.2f)
        typeface = Typeface.DEFAULT_BOLD
        setTextColor(ZColors.T1)
        buttonTintList = ColorStateList.valueOf(ZColors.T1)
        isChecked = prefs.cloudSync
        setOnCheckedChangeListener { _, isChecked ->
            if (prefs.cloudSync != isChecked) {
                prefs.cloudSync = isChecked
                if (TunnelState.state == "connected" || TunnelState.state == "connecting") {
                    applyRestartIfRunning("Автосинхронизация ${if (isChecked) "включена" else "выключена"}")
                }
            }
        }
        makeDpadFocusable(this)
        attachPressFeedback(this)
    }
    syncCard.addView(cloudSyncCheck)
    ov.addView(syncCard, lpMatch(0, 8))

    val learnCard = cardLayout()
    autohostlistCheck = CheckBox(this).apply {
        text = "Автообучение (autohostlist)"
        textSize = sp(12.2f)
        typeface = Typeface.DEFAULT_BOLD
        setTextColor(ZColors.T1)
        buttonTintList = ColorStateList.valueOf(ZColors.T1)
        isChecked = prefs.autohostlistEnabled
        setOnCheckedChangeListener { _, isChecked ->
            if (prefs.autohostlistEnabled != isChecked) {
                prefs.autohostlistEnabled = isChecked
                if (TunnelState.state == "connected" || TunnelState.state == "connecting") {
                    applyRestartIfRunning("Автообучение ${if (isChecked) "включено" else "выключено"}")
                }
            }
        }
        makeDpadFocusable(this)
        attachPressFeedback(this)
    }
    learnCard.addView(autohostlistCheck)
    learnCard.addView(TextView(this).apply {
        text = "Fake-IP 198.19.x.x: при DPI-блоке домен сам попадает в autohostlist.txt и уходит через VPN."
        textSize = sp(10.8f)
        setTextColor(ZColors.T2)
    }, lpMatch(2, 0))
    ov.addView(learnCard, lpMatch(0, 9))

    // 3 metric tiles (VPN / Direct / Auto)
    val tilesRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
    fun makeTile(label: String): Pair<LinearLayout, TextView> {
        val t = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER
            background = boxBg(ZColors.SURFACE, ZColors.BORDER, 1, 14)
            setPadding(dp(8), dp(10), dp(8), dp(10))
        }
        val num = TextView(this).apply {
            text = "0"
            textSize = sp(15f)
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(ZColors.T1)
            fontFeatureSettings = "tnum"
        }
        t.addView(num)
        t.addView(TextView(this).apply {
            text = label
            textSize = sp(9.5f)
            setTextColor(ZColors.T2)
        })
        return t to num
    }
    val (tVpn, nVpn) = makeTile("VPN")
    val (tDir, nDir) = makeTile("Прямых")
    val (tAuto, nAuto) = makeTile("Автосписок")
    routingTileVpn = nVpn
    routingTileDirect = nDir
    routingTileAuto = nAuto
    tilesRow.addView(tVpn, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply { rightMargin = dp(4) })
    tilesRow.addView(tDir, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply { leftMargin = dp(2); rightMargin = dp(2) })
    tilesRow.addView(tAuto, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply { leftMargin = dp(4) })
    ov.addView(tilesRow, lpMatch(0, 9))

    val summaryCard = LinearLayout(this).apply {
        orientation = LinearLayout.HORIZONTAL
        gravity = Gravity.CENTER_VERTICAL
        background = boxBg(ZColors.SURFACE, ZColors.BORDER, 1, 16)
        setPadding(dp(13), dp(10), dp(11), dp(10))
    }
    syncCountsView = TextView(this).apply {
        text = "Загрузка списков…"
        textSize = sp(11f)
        setTextColor(ZColors.T2)
        layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
    }
    autoListBtn = smallPill("Автосписок", false) { showAutoHostListDialog() }
    summaryCard.addView(syncCountsView)
    summaryCard.addView(autoListBtn, LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { leftMargin = dp(8) })
    ov.addView(summaryCard, lpMatch(0, 10))

    syncBtn = actionButton("Синхронизировать с панели сейчас", true) { syncNow() }
    ov.addView(syncBtn)

    // === Sub-tab 1: Списки ===
    val listsScroll = ScrollView(this)
    val ls = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        setPadding(dp(18), dp(12), dp(18), dp(26))
    }
    listsScroll.addView(ls)

    ls.addView(sectionTitle("МОИ ДОМЕНЫ В VPN · vpn-domains.txt"), lpMatch(0, 4))
    customVpnEdit = darkInput("youtube.com\ndiscord.com", 3, true).apply {
        setText(prefs.customVpnDomains)
    }
    ls.addView(customVpnEdit, lpMatch(0, 10))

    ls.addView(sectionTitle("МОИ ДОМЕНЫ НАПРЯМУЮ · direct-dpi.txt"), lpMatch(0, 4))
    customDirectEdit = darkInput("vk.com\nyandex.ru", 3, true).apply {
        setText(prefs.customDirectDomains)
    }
    ls.addView(customDirectEdit, lpMatch(0, 10))

    val subHead = LinearLayout(this).apply {
        orientation = LinearLayout.HORIZONTAL
        gravity = Gravity.CENTER_VERTICAL
    }
    subHead.addView(sectionTitle("ПОДСЕТИ ЧЕРЕЗ VPN (CIDR)").apply {
        layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
    })
    val presetSubBtn = smallPill("+ Telegram / Discord", true) {
        val cur = subnetsEdit.text.toString().lines().map { it.trim() }.filter { it.isNotEmpty() }.toMutableSet()
        cur.addAll(ZGuardPrefs.DEFAULT_TG_DC_SUBNETS)
        subnetsEdit.setText(cur.joinToString("\n"))
        toast("Добавлены подсети Telegram и Discord")
    }
    subHead.addView(presetSubBtn)
    ls.addView(subHead, lpMatch(0, 5))

    subnetsEdit = darkInput("149.154.160.0/20", 4, true).apply {
        setText(prefs.subnetsText)
    }
    ls.addView(subnetsEdit, lpMatch(0, 12))

    ls.addView(actionButton("Сохранить и применить маршруты", true) { saveRoutingAndApply() })

    // === Sub-tab 2: Smart DNS ===
    val dnsScroll = ScrollView(this)
    val ds = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        setPadding(dp(18), dp(12), dp(18), dp(26))
    }
    dnsScroll.addView(ds)

    ds.addView(
        sheetNote("Smart DNS (DoT/DoH/IP) подменяет адрес выбранных сервисов (AI Studio, Gemini) на SNI-прокси."),
        lpMatch(0, 10)
    )

    val vpnDnsCard = cardLayout()
    vpnDnsCard.addView(sectionTitle("VPN DNS"), lpMatch(0, 6))
    vpnDnsEdit = darkInput("1.1.1.1", 1, true).apply { setText(prefs.vpnDns) }
    vpnDnsCard.addView(vpnDnsEdit)
    ds.addView(vpnDnsCard, lpMatch(0, 9))

    val smartCard = cardLayout()
    smartCard.addView(sectionTitle("SMART DNS (ОПЦ.)"), lpMatch(0, 6))
    smartDnsEdit = darkInput("dns.comss.one", 1, true).apply { setText(prefs.smartDns) }
    smartCard.addView(smartDnsEdit, lpMatch(0, 8))

    smartDnsPresetPills.clear()
    val presetRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
    listOf("" to "Выкл", "dns.comss.one" to "comss.one", "dns.malw.link" to "malw.link").forEachIndexed { i, (v, l) ->
        val pill = smallPill(l, prefs.smartDns.equals(v, ignoreCase = true)) {
            smartDnsEdit.setText(v)
            refreshSmartDnsPresetHighlights()
        }
        smartDnsPresetPills += v to pill
        presetRow.addView(pill, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
            if (i > 0) leftMargin = dp(5)
        })
    }
    smartCard.addView(presetRow)
    ds.addView(smartCard, lpMatch(0, 12))

    ds.addView(actionButton("Сохранить DNS", true) { saveRoutingAndApply() })

    routingSubPages = mapOf(
        "overview" to overviewScroll,
        "lists" to listsScroll,
        "dns" to dnsScroll
    )
    routingSubPages.values.forEach { v ->
        v.visibility = View.GONE
        wrap.addView(v, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT))
    }
    showRoutingSubTab("overview", animate = false)
    return wrap
}

internal fun MainActivity.refreshSmartDnsPresetHighlights() {
    val cur = if (isSmartDnsEditReady()) smartDnsEdit.text.toString().trim() else prefs.smartDns
    smartDnsPresetPills.forEach { (v, pill) ->
        val on = cur.equals(v, ignoreCase = true)
        pill.setTextColor(if (on) Color.WHITE else Color.parseColor("#333333"))
        pill.background = boxBg(
            if (on) ZColors.T1 else Color.WHITE,
            if (on) ZColors.T1 else ZColors.BORDER_STRONG,
            1,
            999
        )
    }
}

private val routingTabOrder = listOf("overview", "lists", "dns")

internal fun MainActivity.showRoutingSubTab(tab: String, animate: Boolean = true) {
    if (!isRoutingSubPagesReady()) return
    switchSubTabAnimated(routingSubPages, routingTabOrder, tab, animate)
}

internal fun MainActivity.refreshSyncCountsFromDisk() {
    val dirPath = filesDir.absolutePath
    runLocalBg {
        val raw = try { ZGuardNative.getListsSummary(dirPath).orEmpty() } catch (_: Exception) { "" }
        val obj = try { JSONObject(raw) } catch (_: Exception) { null }
        runOnUiThread {
            if (!isUiAlive()) return@runOnUiThread
            if (obj != null && obj.optBoolean("ok", false)) {
                val v = obj.optInt("vpn_domains", 0)
                val d = obj.optInt("direct_domains", 0)
                val s = obj.optInt("smart_domains", 0)
                val av = obj.optInt("auto_domains", 0)
                val subCnt = obj.optJSONArray("subnets")?.length() ?: 0
                TunnelState.vpnDomains = v
                TunnelState.directDomains = d
                TunnelState.smartDomains = s
                TunnelState.autoDomains = av
                if (isRoutingTilesReady()) {
                    routingTileVpn.text = v.toString()
                    routingTileDirect.text = d.toString()
                    routingTileAuto.text = av.toString()
                }
                if (isSyncCountsReady()) {
                    syncCountsView.text = "Smart-доменов: $s · Подсетей с панели: $subCnt"
                }
                renderState()
            } else if (isSyncCountsReady()) {
                syncCountsView.text = "Списки подключатся при входе в туннель"
            }
        }
    }
}

internal fun MainActivity.syncNow() {
    val raw = prefs.activeLink
    if (raw.isBlank()) {
        toast("Сначала добавьте профиль zguard://")
        return
    }
    val dec = try { JSONObject(ZGuardNative.decodeProfile(raw).orEmpty()) } catch (_: Exception) { null }
    val url = dec?.optString("lists_url").orEmpty()
    if (url.isBlank()) {
        toast("В профиле нет URL списков (lists_url)")
        return
    }
    if (TunnelState.state != "connected") {
        toast("Сначала подключитесь к VPN — панель доступна внутри туннеля")
        return
    }
    syncBtn.text = "Синхронизация…"
    syncBtn.isEnabled = false
    val useAiCloudSync = prefs.getAIConfig().useCloudSync
    runNetBg {
        val res = try {
            val resRaw = ZGuardNative.syncListsNow(url, filesDir.absolutePath, useAiCloudSync).orEmpty()
            JSONObject(resRaw)
        } catch (t: Throwable) {
            JSONObject().put("ok", false).put("error", t.message ?: "Ошибка синхронизации")
        }
        runOnUiThread {
            if (!isUiAlive()) return@runOnUiThread
            syncBtn.text = "Синхронизировать с панели сейчас"
            syncBtn.isEnabled = true
            if (res != null && res.optBoolean("ok", false)) {
                refreshSyncCountsFromDisk()
                val arr = res.optJSONArray("subnets")
                var subnetsChanged = false
                if (arr != null) {
                    val synced = (0 until arr.length()).mapNotNull { arr.optString(it).takeIf { s -> s.isNotBlank() } }
                    if (synced.toSet() != TunnelState.syncedSubnets.toSet()) {
                        TunnelState.syncedSubnets = synced
                        subnetsChanged = true
                    }
                }
                if (subnetsChanged && prefs.routingMode != "full" && TunnelState.state == "connected") {
                    applyRestartIfRunning("Списки и подсети обновлены")
                } else {
                    toast("Списки обновлены с панели")
                }
            } else {
                toast(res?.optString("error", "Ошибка синхронизации") ?: "Ошибка синхронизации")
            }
        }
    }
}

internal fun MainActivity.saveRoutingAndApply() {
    prefs.customVpnDomains = customVpnEdit.text.toString()
    prefs.customDirectDomains = customDirectEdit.text.toString()
    prefs.subnetsText = subnetsEdit.text.toString()
    prefs.vpnDns = vpnDnsEdit.text.toString()
    prefs.smartDns = smartDnsEdit.text.toString()
    refreshSmartDnsPresetHighlights()
    applyRestartIfRunning("Маршруты и DNS сохранены")
}
