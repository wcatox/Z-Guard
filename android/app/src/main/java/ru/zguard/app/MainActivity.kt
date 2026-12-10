package ru.zguard.app

import android.Manifest
import android.app.Activity
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.text.InputType
import android.view.Gravity
import android.view.ViewGroup
import android.widget.*
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import org.json.JSONObject

class MainActivity : AppCompatActivity() {

    private val prefs by lazy { getSharedPreferences("zguard_prefs", Context.MODE_PRIVATE) }

    private lateinit var statusView: TextView
    private lateinit var profileView: TextView
    private lateinit var statsView: TextView
    private lateinit var linkInput: EditText
    private lateinit var connectBtn: Button
    private lateinit var excludedBtn: Button
    private lateinit var logsView: TextView

    private val vpnPrepareLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { res ->
        if (res.resultCode == Activity.RESULT_OK) {
            startVpnService()
        } else {
            Toast.makeText(this, "Разрешите VPN-подключение", Toast.LENGTH_SHORT).show()
        }
    }

    private val notifPermLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            if (ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS)
                != PackageManager.PERMISSION_GRANTED
            ) {
                notifPermLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            }
        }

        val dp = { v: Int -> (v * resources.displayMetrics.density).toInt() }
        val cardBg = { color: Int ->
            GradientDrawable().apply {
                setColor(color)
                cornerRadius = dp(14).toFloat()
            }
        }

        val scroll = ScrollView(this).apply {
            setBackgroundColor(Color.parseColor("#111317"))
        }
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(20), dp(16), dp(24))
        }
        scroll.addView(root)

        val title = TextView(this).apply {
            text = "Z-GUARD"
            textSize = 22f
            setTypeface(null, Typeface.BOLD)
            setTextColor(Color.parseColor("#F1F5F9"))
        }
        root.addView(title)

        statusView = TextView(this).apply {
            textSize = 15f
            setPadding(dp(14), dp(12), dp(14), dp(12))
            background = cardBg(Color.parseColor("#1A1D24"))
            setTextColor(Color.parseColor("#94A3B8"))
        }
        root.addView(statusView, lpMatch(dp(10), 0))

        connectBtn = Button(this).apply {
            textSize = 16f
            setTypeface(null, Typeface.BOLD)
            setTextColor(Color.WHITE)
            setPadding(0, dp(14), 0, dp(14))
            setOnClickListener { onConnectToggle() }
        }
        root.addView(connectBtn, lpMatch(dp(10), 0))

        statsView = TextView(this).apply {
            textSize = 13f
            setTextColor(Color.parseColor("#94A3B8"))
            gravity = Gravity.CENTER_HORIZONTAL
        }
        root.addView(statsView, lpMatch(dp(8), 0))

        val profileCard = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(14), dp(14), dp(14), dp(14))
            background = cardBg(Color.parseColor("#1A1D24"))
        }
        profileView = TextView(this).apply {
            textSize = 13f
            setTextColor(Color.parseColor("#CBD5E1"))
        }
        profileCard.addView(profileView)

        linkInput = EditText(this).apply {
            hint = "Вставьте zguard://..."
            setHintTextColor(Color.parseColor("#64748B"))
            setTextColor(Color.parseColor("#F8FAFC"))
            textSize = 12f
            maxLines = 3
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE
            setText(prefs.getString("link", ""))
        }
        profileCard.addView(linkInput, lpMatch(dp(8), 0))

        val btnRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        val pasteBtn = Button(this).apply {
            text = "Из буфера"
            setOnClickListener { pasteFromClipboard() }
        }
        val saveBtn = Button(this).apply {
            text = "Сохранить профиль"
            setOnClickListener { saveProfileFromInput() }
        }
        btnRow.addView(pasteBtn, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        btnRow.addView(saveBtn, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        profileCard.addView(btnRow, lpMatch(dp(6), 0))

        excludedBtn = Button(this).apply {
            setOnClickListener { showExcludedAppsDialog() }
        }
        profileCard.addView(excludedBtn, lpMatch(dp(8), 0))
        root.addView(profileCard, lpMatch(dp(12), 0))

        val logsLabel = TextView(this).apply {
            text = "Журнал работы"
            textSize = 13f
            setTextColor(Color.parseColor("#94A3B8"))
        }
        root.addView(logsLabel, lpMatch(dp(14), 0))

        logsView = TextView(this).apply {
            textSize = 11f
            typeface = Typeface.MONOSPACE
            setTextColor(Color.parseColor("#CBD5E1"))
            setPadding(dp(12), dp(10), dp(12), dp(10))
            background = cardBg(Color.parseColor("#0D0F13"))
            minHeight = dp(160)
        }
        root.addView(logsView, lpMatch(dp(6), 0))

        setContentView(scroll)
        refreshProfileLabel()
        refreshExcludedLabel()
        renderState()
    }

    override fun onStart() {
        super.onStart()
        TunnelState.listener = { runOnUiThread { renderState() } }
        renderState()
    }

    override fun onStop() {
        TunnelState.listener = null
        super.onStop()
    }

    private fun lpMatch(topPx: Int, bottomPx: Int): LinearLayout.LayoutParams =
        LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
            topMargin = topPx
            bottomMargin = bottomPx
        }

    private fun pasteFromClipboard() {
        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        val txt = cm.primaryClip?.getItemAt(0)?.coerceToText(this)?.toString()?.trim().orEmpty()
        if (txt.isEmpty()) {
            Toast.makeText(this, "Буфер обмена пуст", Toast.LENGTH_SHORT).show()
            return
        }
        linkInput.setText(txt)
        saveProfileFromInput()
    }

    private fun saveProfileFromInput() {
        val raw = linkInput.text.toString().trim()
        val parsed = JSONObject(ZGuardNative.decodeProfile(raw))
        if (!parsed.optBoolean("ok", false)) {
            Toast.makeText(this, parsed.optString("error", "Неверная ссылка"), Toast.LENGTH_LONG).show()
            return
        }
        prefs.edit().putString("link", raw).apply()
        refreshProfileLabel()
        Toast.makeText(this, "Профиль сохранён", Toast.LENGTH_SHORT).show()
    }

    private fun refreshProfileLabel() {
        val raw = prefs.getString("link", "").orEmpty()
        if (raw.isEmpty()) {
            profileView.text = "Профиль не загружен. Вставьте ссылку zguard://"
            return
        }
        val parsed = JSONObject(ZGuardNative.decodeProfile(raw))
        if (!parsed.optBoolean("ok", false)) {
            profileView.text = "Ошибка профиля: ${parsed.optString("error")}"
            return
        }
        profileView.text = "Профиль: ${parsed.optString("name")}\n" +
            "Сервер: ${parsed.optString("endpoint")}:${parsed.optInt("port")} (${parsed.optString("transport")})\n" +
            "TUN: ${parsed.optString("address")}/32 • DNS: ${parsed.optString("vpn_dns")}"
    }

    private fun getExcludedSet(): MutableSet<String> =
        prefs.getStringSet("excluded", emptySet())?.toMutableSet() ?: mutableSetOf()

    private fun refreshExcludedLabel() {
        val cnt = getExcludedSet().size
        excludedBtn.text = if (cnt == 0) {
            "Весь трафик (выбрать исключения: 0)"
        } else {
            "Исключено приложений из VPN: $cnt"
        }
    }

    private fun showExcludedAppsDialog() {
        val pm = packageManager
        val apps = pm.getInstalledApplications(PackageManager.GET_META_DATA)
            .filter { (it.flags and ApplicationInfo.FLAG_SYSTEM) == 0 && it.packageName != packageName }
            .map { pm.getApplicationLabel(it).toString() to it.packageName }
            .sortedBy { it.first.lowercase() }

        val current = getExcludedSet()
        val labels = apps.map { "${it.first}\n(${it.second})" }.toTypedArray()
        val checked = BooleanArray(apps.size) { i -> current.contains(apps[i].second) }

        val ruDefaults = listOf(
            "ru.sberbankmobile", "com.idamob.tinkoff.android", "ru.alfabank.mobile.android",
            "ru.vtb24.mobilebanking.android", "ru.rostel", "ru.ozon.app.android",
            "com.wildberries.ru", "com.avito.android", "ru.yandex.searchplugin",
            "ru.yandex.yandexmaps", "ru.yandex.taxi", "com.vkontakte.android",
            "ru.mts.mymts", "ru.megafon.mlk", "ru.beeline.services"
        )

        AlertDialog.Builder(this)
            .setTitle("Приложения напрямую (без VPN)")
            .setMultiChoiceItems(labels, checked) { _, which, isChecked ->
                checked[which] = isChecked
            }
            .setNeutralButton("Авто РФ-банки/сервисы") { _, _ ->
                val next = current.toMutableSet()
                for (app in apps) {
                    if (ruDefaults.any { app.second.startsWith(it) }) next.add(app.second)
                }
                prefs.edit().putStringSet("excluded", next).apply()
                refreshExcludedLabel()
                Toast.makeText(this, "Отмечены установленные РФ-приложения: ${next.size}", Toast.LENGTH_SHORT).show()
            }
            .setPositiveButton("Сохранить") { _, _ ->
                val next = mutableSetOf<String>()
                for (i in apps.indices) {
                    if (checked[i]) next.add(apps[i].second)
                }
                prefs.edit().putStringSet("excluded", next).apply()
                refreshExcludedLabel()
            }
            .setNegativeButton("Отмена", null)
            .show()
    }

    private fun onConnectToggle() {
        if (TunnelState.state == "connected" || TunnelState.state == "connecting") {
            startService(Intent(this, ZGuardVpnService::class.java).apply {
                action = ZGuardVpnService.ACTION_STOP
            })
            return
        }
        val raw = linkInput.text.toString().trim()
        if (raw.isNotEmpty() && raw != prefs.getString("link", "")) {
            saveProfileFromInput()
        }
        val saved = prefs.getString("link", "").orEmpty()
        if (saved.isEmpty()) {
            Toast.makeText(this, "Сначала вставьте ссылку zguard://", Toast.LENGTH_SHORT).show()
            return
        }
        val prep = VpnService.prepare(this)
        if (prep != null) {
            vpnPrepareLauncher.launch(prep)
        } else {
            startVpnService()
        }
    }

    private fun startVpnService() {
        val saved = prefs.getString("link", "").orEmpty()
        val intent = Intent(this, ZGuardVpnService::class.java).apply {
            action = ZGuardVpnService.ACTION_START
            putExtra(ZGuardVpnService.EXTRA_LINK, saved)
            putStringArrayListExtra(ZGuardVpnService.EXTRA_EXCLUDED, ArrayList(getExcludedSet()))
        }
        ContextCompat.startForegroundService(this, intent)
    }

    private fun renderState() {
        when (TunnelState.state) {
            "connected" -> {
                val ping = if (TunnelState.pingMs >= 0) " • ${TunnelState.pingMs} мс" else ""
                statusView.text = "● Подключён$ping"
                statusView.setTextColor(Color.parseColor("#34D399"))
                connectBtn.text = "ОТКЛЮЧИТЬ"
                connectBtn.setBackgroundColor(Color.parseColor("#B91C1C"))
            }
            "connecting" -> {
                statusView.text = "◐ Подключение (${TunnelState.endpointInfo})…"
                statusView.setTextColor(Color.parseColor("#FBBF24"))
                connectBtn.text = "ОТМЕНИТЬ"
                connectBtn.setBackgroundColor(Color.parseColor("#92400E"))
            }
            "error" -> {
                statusView.text = "✕ Ошибка: ${TunnelState.error}"
                statusView.setTextColor(Color.parseColor("#F87171"))
                connectBtn.text = "ПОДКЛЮЧИТЬ"
                connectBtn.setBackgroundColor(Color.parseColor("#059669"))
            }
            else -> {
                statusView.text = "○ Отключён"
                statusView.setTextColor(Color.parseColor("#94A3B8"))
                connectBtn.text = "ПОДКЛЮЧИТЬ"
                connectBtn.setBackgroundColor(Color.parseColor("#059669"))
            }
        }
        statsView.text = "↓ ${fmtBytes(TunnelState.rxBytes)}   ↑ ${fmtBytes(TunnelState.txBytes)}"
        logsView.text = TunnelState.logs.ifBlank { "Логи появятся после подключения…" }
    }

    private fun fmtBytes(b: Long): String = when {
        b < 1024 -> "$b Б"
        b < 1024 * 1024 -> "${b / 1024} КБ"
        else -> String.format("%.1f МБ", b / (1024.0 * 1024.0))
    }
}