package ru.zguard.app

import android.graphics.Color
import android.graphics.Typeface
import android.text.TextUtils
import android.view.Gravity
import android.view.ViewGroup
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import androidx.appcompat.app.AlertDialog
import org.json.JSONArray
import org.json.JSONObject

internal fun MainActivity.fetchAutoDomains(): List<String> {
    val obj = try {
        JSONObject(ZGuardNative.getAutoDomains(filesDir.absolutePath).orEmpty())
    } catch (_: Exception) {
        null
    } ?: return emptyList()
    if (!obj.optBoolean("ok", false)) return emptyList()
    val arr = obj.optJSONArray("domains") ?: JSONArray()
    return (0 until arr.length()).mapNotNull { arr.optString(it).takeIf { s -> s.isNotBlank() } }
}

internal fun MainActivity.autoActionText(res: JSONObject?, okMsg: String): String =
    if (res != null && res.optBoolean("ok", false)) {
        "$okMsg (осталось: ${res.optInt("count", 0)})"
    } else {
        res?.optString("error", "Ошибка операции")?.ifBlank { "Ошибка операции" } ?: "Ошибка операции"
    }

internal fun MainActivity.smallListAction(label: String, color: Int, onTap: () -> Unit): TextView =
    TextView(this).apply {
        text = label
        textSize = 11f
        typeface = Typeface.DEFAULT_BOLD
        setTextColor(color)
        setPadding(dp(8), dp(6), dp(8), dp(6))
        background = boxBg(Color.WHITE, ZColors.BORDER_STRONG, 1, 8)
        isClickable = true
        setOnClickListener { onTap() }
        makeDpadFocusable(this)
        attachPressFeedback(this)
    }

/** Диалог автосписка: просмотр, удаление, очистка, перенос в vpn-domains.txt / direct-dpi.txt. */
internal fun MainActivity.showAutoHostListDialog() {
    val counter = TextView(this).apply {
        text = "Загрузка…"
        textSize = 12f
        setTextColor(ZColors.T2)
    }
    val listWrap = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
    val scroll = ScrollView(this).apply {
        isVerticalScrollBarEnabled = true
        addView(listWrap)
    }

    var dialog: AlertDialog? = null

    fun renderDomains(domains: List<String>) {
        if (!isUiAlive()) return
        counter.text = "Выучено доменов: ${domains.size}"
        dialog?.setTitle("Автосписок — ${domains.size}")
        listWrap.removeAllViews()
        if (domains.isEmpty()) {
            listWrap.addView(TextView(this).apply {
                text = "Пока пусто. Домены появятся, когда туннель увидит DPI-блокировку TLS."
                textSize = 12.2f
                setTextColor(ZColors.T2)
                setPadding(dp(4), dp(10), dp(4), dp(10))
            })
            return
        }
        for (dom in domains) {
            val row = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                background = boxBg(ZColors.SURFACE, ZColors.BORDER, 1, 12)
                setPadding(dp(10), dp(7), dp(8), dp(7))
                layoutParams = LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT
                ).apply { bottomMargin = dp(5) }
            }
            row.addView(TextView(this).apply {
                text = dom
                textSize = 11.8f
                typeface = Typeface.MONOSPACE
                setTextColor(ZColors.T1)
                maxLines = 1
                ellipsize = TextUtils.TruncateAt.MIDDLE
                layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
            })
            val moveTap: (String, String) -> Unit = { target, okMsg ->
                val dirPath = filesDir.absolutePath
                runLocalBg {
                    val res = try {
                        JSONObject(ZGuardNative.moveAutoDomain(dirPath, dom, target).orEmpty())
                    } catch (_: Exception) {
                        null
                    }
                    val next = fetchAutoDomains()
                    runOnUiThread {
                        if (!isUiAlive()) return@runOnUiThread
                        toast(autoActionText(res, okMsg))
                        refreshSyncCountsFromDisk()
                        renderDomains(next)
                    }
                }
            }
            row.addView(
                smallListAction("→ VPN", ZColors.T1) { moveTap("vpn", "Перенесён в vpn-domains.txt") },
                LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT
                ).apply { leftMargin = dp(4) }
            )
            row.addView(
                smallListAction("→ Direct", ZColors.T2) { moveTap("direct", "Перенесён в direct-dpi.txt") },
                LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT
                ).apply { leftMargin = dp(4) }
            )
            row.addView(
                smallListAction("✕", ZColors.ERR) {
                    val dirPath = filesDir.absolutePath
                    runLocalBg {
                        val res = try {
                            JSONObject(ZGuardNative.removeAutoDomain(dirPath, dom).orEmpty())
                        } catch (_: Exception) {
                            null
                        }
                        val next = fetchAutoDomains()
                        runOnUiThread {
                            if (!isUiAlive()) return@runOnUiThread
                            toast(autoActionText(res, "Удалён"))
                            refreshSyncCountsFromDisk()
                            renderDomains(next)
                        }
                    }
                },
                LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT
                ).apply { leftMargin = dp(4) }
            )
            makeDpadFocusable(row)
            listWrap.addView(row)
        }
        if (isTvMode() && listWrap.childCount > 0 && listWrap.focusedChild == null) {
            listWrap.getChildAt(0)?.requestFocus()
        }
    }

    val container = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        setPadding(dp(18), dp(8), dp(18), dp(6))
        setBackgroundColor(Color.WHITE)
        addView(counter)
        addView(scroll, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, dp(340)
        ).apply { topMargin = dp(8) })
    }

    dialog = AlertDialog.Builder(this, androidx.appcompat.R.style.Theme_AppCompat_Light_Dialog_Alert)
        .setTitle("Автосписок (autohostlist.txt)")
        .setView(container)
        .setNeutralButton("Очистить всё") { _, _ ->
            val dirPath = filesDir.absolutePath
            runLocalBg {
                val res = try {
                    JSONObject(ZGuardNative.clearAutoDomains(dirPath).orEmpty())
                } catch (_: Exception) {
                    null
                }
                runOnUiThread {
                    if (!isUiAlive()) return@runOnUiThread
                    toast(autoActionText(res, "Автосписок очищен"))
                    refreshSyncCountsFromDisk()
                }
            }
        }
        .setPositiveButton("Закрыть") { d, _ -> d.dismiss() }
        .create()
    if (!isUiAlive()) return
    trackDialog(dialog!!).show()
    runLocalBg {
        val initial = fetchAutoDomains()
        runOnUiThread {
            if (!isUiAlive()) return@runOnUiThread
            renderDomains(initial)
        }
    }
}
