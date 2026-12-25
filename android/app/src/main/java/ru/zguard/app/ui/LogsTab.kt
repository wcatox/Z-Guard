package ru.zguard.app

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.graphics.Color
import android.graphics.Typeface
import android.view.View
import android.view.ViewGroup
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView

/**
 * Monochrome 2-tab Journal & DPI info bottom sheet.
 * Real live logs from TunnelState + honest Android autohostlist/DPI explanation.
 */
internal fun MainActivity.buildLogsTab(): LinearLayout {
    val wrap = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }

    // === Sub-tab 0: Журнал ===
    val logsCol = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        setPadding(dp(18), dp(12), dp(18), dp(22))
    }

    diagBar = TextView(this).apply {
        textSize = sp(10.5f)
        typeface = Typeface.MONOSPACE
        setTextColor(Color.parseColor("#3A3A3A"))
        background = boxBg(ZColors.SURFACE, ZColors.BORDER, 1, 12)
        setPadding(dp(11), dp(8), dp(11), dp(8))
    }
    logsCol.addView(diagBar, lpMatch(0, 8))

    val logScroll = ScrollView(this).apply {
        background = boxBg(ZColors.LOG_BG, Color.argb(40, 15, 15, 15), 1, 14)
        setPadding(dp(12), dp(10), dp(12), dp(10))
        layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f)
    }
    logsView = TextView(this).apply {
        textSize = sp(10.5f)
        typeface = Typeface.MONOSPACE
        setTextColor(Color.parseColor("#D6D6DC"))
        setTextIsSelectable(true)
    }
    logScroll.addView(logsView)
    logsCol.addView(logScroll)

    val row = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
    val copyBtn = actionButton("Копировать логи", false) {
        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        cm.setPrimaryClip(ClipData.newPlainText("Z-Guard Logs", TunnelState.logs))
        toast("Логи скопированы")
    }
    val clearBtn = actionButton("Очистить экран", false) {
        clearedLogsSnapshot = TunnelState.logs
        clearedLogsTail = TunnelState.logs.split('\n').filter { it.isNotEmpty() }.takeLast(6)
        lastRenderedLogs = "Ожидание новых записей…"
        logsView.text = lastRenderedLogs
    }
    row.addView(copyBtn, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply { rightMargin = dp(5) })
    row.addView(clearBtn, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply { leftMargin = dp(5) })
    logsCol.addView(row, lpMatch(10, 8))

    logsCol.addView(actionButton("ИИ-доктор сети", true) { openSheet("ai", "helper") })

    // === Sub-tab 1: DPI / Автообучение ===
    val dpiScroll = ScrollView(this)
    val dpiCol = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        setPadding(dp(18), dp(12), dp(18), dp(26))
    }
    dpiScroll.addView(dpiCol)

    dpiCol.addView(
        sheetNote("На Android DPI-блокировки отслеживает встроенный Rust probe-релей (Fake-IP 198.19.x.x): при обрыве TLS домен автоматически переносится в autohostlist.txt и уходит через WireGuard-туннель."),
        lpMatch(0, 10)
    )
    val infoCard = cardLayout()
    infoCard.addView(sectionTitle("СТАТУС АВТООБУЧЕНИЯ"), lpMatch(0, 6))
    infoCard.addView(TextView(this).apply {
        text = "Редактирование стратегий zapret2 / Lua (WinDivert / NFQUEUE) работает в Windows-клиенте и в веб-панели VPS — Android использует лёгкий VpnService + gotatun без root."
        textSize = sp(11.5f)
        setTextColor(ZColors.T2)
    }, lpMatch(0, 10))
    infoCard.addView(actionButton("Открыть автосписок (autohostlist)", true) { showAutoHostListDialog() })
    dpiCol.addView(infoCard, lpMatch(0, 10))
    dpiCol.addView(actionButton("Открыть панель сервера", false) { openSheet("panel") })

    logsSubPages = mapOf(
        "logs" to logsCol,
        "dpi" to dpiScroll
    )
    logsSubPages.values.forEach { v ->
        v.visibility = View.GONE
        wrap.addView(v, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT))
    }
    showLogsSubTab("logs", animate = false)
    return wrap
}

private val logsTabOrder = listOf("logs", "dpi")

internal fun MainActivity.showLogsSubTab(tab: String, animate: Boolean = true) {
    if (!isLogsSubPagesReady()) return
    switchSubTabAnimated(logsSubPages, logsTabOrder, tab, animate)
}
