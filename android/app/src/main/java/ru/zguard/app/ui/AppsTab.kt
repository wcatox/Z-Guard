package ru.zguard.app

import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.content.res.ColorStateList
import android.graphics.Color
import android.graphics.Typeface
import android.text.Editable
import android.text.TextWatcher
import android.view.Gravity
import android.view.ViewGroup
import android.widget.CheckBox
import android.widget.LinearLayout
import android.widget.ListView
import android.widget.TextView

/**
 * Monochrome white-sheet Apps split-tunneling manager.
 */
internal fun MainActivity.buildAppsTab(): LinearLayout {
    val col = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        setPadding(dp(18), dp(12), dp(18), dp(12))
    }

    val segWrap = LinearLayout(this).apply {
        orientation = LinearLayout.HORIZONTAL
    }
    appModeButtons = mutableListOf()
    listOf("exclude" to "Исключить выбранные", "only" to "Только выбранные").forEachIndexed { idx, (key, label) ->
        val b = actionButton(label, false) {
            prefs.appSplitMode = key
            refreshAppModeButtons()
        }
        b.textSize = sp(11.2f)
        b.setPadding(dp(8), dp(9), dp(8), dp(9))
        appModeButtons += b
        segWrap.addView(b, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
            if (idx == 0) rightMargin = dp(4) else leftMargin = dp(4)
        })
    }
    col.addView(segWrap, lpMatch(0, 8))

    appSearchInput = darkInput("Поиск по названию или пакету…").apply {
        addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {}
            override fun afterTextChanged(s: Editable?) { filterApps(s?.toString().orEmpty()) }
        })
    }
    col.addView(appSearchInput, lpMatch(0, 8))

    val actRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
    val ruBtn = actionButton("Авто РФ-банки", false) { selectRuDefaultsApps() }
    val clrBtn = actionButton("Сбросить", false) {
        prefs.appPackages = mutableSetOf()
        refreshAppModeButtons()
        appsAdapter.notifyDataSetChanged()
    }
    val applyAppsBtn = actionButton("Применить", true) { applyRestartIfRunning("Список приложений применён") }
    ruBtn.textSize = sp(10.8f); ruBtn.setPadding(dp(6), dp(9), dp(6), dp(9))
    clrBtn.textSize = sp(10.8f); clrBtn.setPadding(dp(6), dp(9), dp(6), dp(9))
    applyAppsBtn.textSize = sp(10.8f); applyAppsBtn.setPadding(dp(6), dp(9), dp(6), dp(9))
    actRow.addView(ruBtn, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1.3f).apply { rightMargin = dp(4) })
    actRow.addView(clrBtn, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 0.9f).apply { rightMargin = dp(4) })
    actRow.addView(applyAppsBtn, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
    col.addView(actRow, lpMatch(0, 6))

    val metaRow = LinearLayout(this).apply {
        orientation = LinearLayout.HORIZONTAL
        gravity = Gravity.CENTER_VERTICAL
    }
    appCountLabel = TextView(this).apply {
        textSize = sp(11f)
        setTextColor(ZColors.T2)
        layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
    }
    showSystemAppsCheck = CheckBox(this).apply {
        text = "Системные"
        textSize = sp(11f)
        setTextColor(ZColors.T2)
        buttonTintList = ColorStateList.valueOf(ZColors.T1)
        isChecked = showSystemApps
        setOnCheckedChangeListener { _, isChecked ->
            if (showSystemApps != isChecked) {
                showSystemApps = isChecked
                loadInstalledAppsAsync()
            }
        }
        makeDpadFocusable(this)
    }
    metaRow.addView(appCountLabel)
    metaRow.addView(showSystemAppsCheck)
    col.addView(metaRow, lpMatch(0, 6))

    appsAdapter = AppsAdapter()
    appsListView = ListView(this).apply {
        divider = null
        dividerHeight = dp(6)
        adapter = appsAdapter
        layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f)
    }
    col.addView(appsListView)

    refreshAppModeButtons()
    return col
}

internal fun MainActivity.refreshAppModeButtons() {
    val isOnly = prefs.appSplitMode == "only"
    appModeButtons.forEachIndexed { idx, b ->
        val on = (idx == 0 && !isOnly) || (idx == 1 && isOnly)
        b.background = rippleDrawable(
            if (on) ZColors.T1 else ZColors.SURFACE,
            if (on) ZColors.T1 else ZColors.BORDER,
            12,
            darkRipple = !on
        )
        b.setTextColor(if (on) Color.WHITE else ZColors.T1)
        b.typeface = if (on) Typeface.DEFAULT_BOLD else Typeface.DEFAULT
    }
    val cnt = prefs.appPackages.size
    appCountLabel.text = if (isOnly) {
        if (cnt == 0) "0 выбрано (работает весь трафик)"
        else "VPN ТОЛЬКО для выбранных: $cnt"
    } else {
        "Исключено из VPN (напрямую): $cnt"
    }
}

internal fun MainActivity.loadInstalledAppsAsync() {
    val includeAllSystem = showSystemApps
    runLocalBg {
        val pm = packageManager
        val launchable = try {
            val launchIntent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
            pm.queryIntentActivities(launchIntent, 0)
                .mapNotNull { it.activityInfo?.packageName }
                .toHashSet()
        } catch (_: Exception) {
            emptySet()
        }
        val selected = prefs.appPackages
        val loaded = pm.getInstalledApplications(PackageManager.GET_META_DATA)
            .filter { info ->
                info.packageName != packageName && (
                    includeAllSystem ||
                        (info.flags and ApplicationInfo.FLAG_SYSTEM) == 0 ||
                        launchable.contains(info.packageName) ||
                        selected.contains(info.packageName)
                    )
            }
            .map { AppEntry(pm.getApplicationLabel(it).toString(), it.packageName, it) }
            .sortedWith(compareByDescending<AppEntry> { selected.contains(it.pkg) }.thenBy { it.label.lowercase() })
        runOnUiThread {
            if (!isUiAlive()) return@runOnUiThread
            allApps = loaded
            filterApps(appSearchInput.text?.toString().orEmpty())
        }
    }
}

internal fun MainActivity.filterApps(query: String) {
    val q = query.trim().lowercase()
    filteredApps = if (q.isEmpty()) allApps else allApps.filter {
        it.label.lowercase().contains(q) || it.pkg.lowercase().contains(q)
    }
    appsAdapter.notifyDataSetChanged()
}

internal fun MainActivity.selectRuDefaultsApps() {
    val ruDefaults = listOf(
        "ru.sberbankmobile", "com.idamob.tinkoff.android", "ru.alfabank.mobile.android",
        "ru.vtb24.mobilebanking.android", "ru.rostel", "ru.ozon.app.android",
        "com.wildberries.ru", "com.avito.android", "ru.yandex.searchplugin",
        "ru.yandex.yandexmaps", "ru.yandex.taxi", "com.vkontakte.android",
        "ru.mts.mymts", "ru.megafon.mlk", "ru.beeline.services",
        "ru.nspk.mirpay", "com.vk.vkvideo", "ru.rutube.app"
    )
    val next = prefs.appPackages
    var added = 0
    for (a in allApps) {
        if (ruDefaults.any { a.pkg.startsWith(it) } && next.add(a.pkg)) added++
    }
    prefs.appPackages = next
    refreshAppModeButtons()
    appsAdapter.notifyDataSetChanged()
    toast("Отмечено РФ-приложений: ${next.size} (+$added)")
}
