package ru.zguard.app

import android.Manifest
import android.app.Activity
import android.content.ClipData
import android.content.ClipboardManager
import android.content.ComponentCallbacks2
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.res.ColorStateList
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.Drawable
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.text.TextUtils
import android.util.LruCache
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.widget.BaseAdapter
import android.widget.CheckBox
import android.widget.EditText
import android.widget.FrameLayout
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ListView
import android.widget.ScrollView
import android.widget.TextView
import androidx.activity.OnBackPressedCallback
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.core.view.ViewCompat
import androidx.core.view.WindowCompat
import androidx.core.view.WindowInsetsCompat
import androidx.core.view.WindowInsetsControllerCompat
import org.json.JSONObject
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicLong

class MainActivity : AppCompatActivity() {

    internal lateinit var prefs: ZGuardPrefs
    internal val bgExec = Executors.newFixedThreadPool(2) { r ->
        Thread(r, "zguard-ui-local").apply { isDaemon = true }
    }
    internal val netExec = Executors.newFixedThreadPool(2) { r ->
        Thread(r, "zguard-ui-net").apply { isDaemon = true }
    }
    internal val aiSaveExec = Executors.newSingleThreadExecutor { r ->
        Thread(r, "zguard-ai-save").apply { isDaemon = true }
    }
    internal val iconCache = LruCache<String, Drawable>(160)
    internal var showSystemApps = false
    internal var aiUiUpdating = false
    @Volatile internal var aiHasUnsavedEdits = false
    internal var aiKeyWasEdited = false
    internal val aiRefreshSeq = AtomicLong(0L)
    internal var cachedProfileLink: String = ""
    internal var cachedProfileJson: JSONObject? = null
    internal var clearedLogsSnapshot: String = ""
    internal var clearedLogsTail: List<String> = emptyList()
    internal var lastRenderedLogs: String = ""
    internal var lastTunnelStateForLogs: String = ""
    internal var activeDialog: android.app.Dialog? = null

    internal fun runLocalBg(block: () -> Unit) {
        if (bgExec.isShutdown || bgExec.isTerminated) return
        try {
            bgExec.execute(block)
        } catch (_: java.util.concurrent.RejectedExecutionException) {
        }
    }

    internal fun runNetBg(block: () -> Unit) {
        if (netExec.isShutdown || netExec.isTerminated) return
        try {
            netExec.execute(block)
        } catch (_: java.util.concurrent.RejectedExecutionException) {
        }
    }

    internal fun runAiSaveBg(block: () -> Unit) {
        if (aiSaveExec.isShutdown || aiSaveExec.isTerminated) return
        try {
            aiSaveExec.execute(block)
        } catch (_: java.util.concurrent.RejectedExecutionException) {
        }
    }

    internal fun <D : android.app.Dialog> trackDialog(dialog: D): D {
        if (activeDialog !== dialog) {
            try {
                activeDialog?.dismiss()
            } catch (_: Exception) {
            }
        }
        activeDialog = dialog
        dialog.setOnDismissListener {
            if (activeDialog === dialog) activeDialog = null
        }
        return dialog
    }

    internal fun isUiAlive(): Boolean = !isFinishing && !isDestroyed
    internal fun isSyncCountsReady(): Boolean = ::syncCountsView.isInitialized
    internal fun isAiSubPagesReady(): Boolean = ::aiSubPages.isInitialized
    internal fun isLogsSubPagesReady(): Boolean = ::logsSubPages.isInitialized
    internal fun isRoutingSubPagesReady(): Boolean = ::routingSubPages.isInitialized
    internal fun isRoutingTilesReady(): Boolean =
        ::routingTileVpn.isInitialized && ::routingTileDirect.isInitialized && ::routingTileAuto.isInitialized
    internal fun isProfilesUiReady(): Boolean = ::profilesListContainer.isInitialized
    internal fun isProfilesHeaderReady(): Boolean = ::profilesHeaderLabel.isInitialized
    internal fun isProfilesMaskReady(): Boolean = ::profilesMaskBtn.isInitialized
    internal fun isWarpUiReady(): Boolean = ::profModeVpsBtn.isInitialized && ::profWarpSection.isInitialized
    internal fun isLogsViewsReady(): Boolean = ::diagBar.isInitialized && ::logsView.isInitialized
    internal fun isSmartDnsEditReady(): Boolean = ::smartDnsEdit.isInitialized

    // Space backdrop & scene views
    internal lateinit var spaceBackdrop: SpaceBackdropView
    internal lateinit var spacePlanet: SpacePlanetView
    internal lateinit var spaceProfilePill: LinearLayout
    internal lateinit var spacePillDot: View
    internal lateinit var spacePillText: TextView
    internal lateinit var spaceEyeBtn: ImageView
    internal lateinit var spaceProtoSwitch: SpaceSegSwitch
    internal lateinit var spacePowerBlob: SpaceBlobView
    internal lateinit var spacePowerIcon: ImageView
    internal lateinit var spaceModeSwitch: SpaceSegSwitch
    internal lateinit var spaceAutoBadge: TextView
    internal lateinit var spaceStateBadge: LinearLayout
    internal lateinit var spaceHudDot: View
    internal lateinit var spaceHudStateText: TextView
    internal lateinit var spaceTimerText: TextView
    internal lateinit var spaceNodeLine: TextView
    internal lateinit var spaceStatDown: TextView
    internal lateinit var spaceStatUp: TextView
    internal lateinit var spaceStatTotal: TextView

    // Sheet overlay & cached pages
    private lateinit var spaceSheet: SpaceSheet
    private lateinit var routingSheetView: View
    private lateinit var profilesSheetView: View
    private lateinit var appsSheetView: View
    private lateinit var aiSheetView: View
    private lateinit var logsSheetView: View
    private lateinit var settingsSheetView: View
    private lateinit var panelSheetView: View

    // Floating stone bobbing animations (visuals only; button hitboxes remain stationary)
    internal class StoneFloater(
        val ampDp: Float,
        val periodSec: Float,
        val phaseRad: Float,
        val apply: (Float) -> Unit
    )
    internal val stoneFloaters = mutableListOf<StoneFloater>()
    internal var stoneAnimator: android.animation.ValueAnimator? = null
    internal var stoneAnimStartMs: Long = 0L

    // Profiles sheet
    internal lateinit var profilesHeaderLabel: TextView
    internal lateinit var profilesMaskBtn: TextView
    internal lateinit var profilesListContainer: LinearLayout
    internal lateinit var profModeThumb: View
    internal lateinit var profModeVpsBtn: TextView
    internal lateinit var profModeWarpBtn: TextView
    internal lateinit var profVpsSection: LinearLayout
    internal lateinit var profWarpSection: LinearLayout
    internal var profLastModeWarp: Boolean? = null
    internal lateinit var warpEndpointInput: EditText
    internal lateinit var warpSmartDnsCheck: CheckBox
    internal lateinit var warpSmartDnsInput: EditText
    internal lateinit var warpReservedCheck: CheckBox
    internal var warpMtuButtons = mutableListOf<Pair<Int, TextView>>()
    internal var warpNoiseButtons = mutableListOf<Pair<String, TextView>>()
    internal lateinit var warpScanResultsBox: LinearLayout
    internal lateinit var warpProbeOutput: TextView
    internal lateinit var warpImportInput: EditText
    internal lateinit var warpScanBtn: TextView
    internal lateinit var warpTraceBtn: TextView
    internal lateinit var warpSpeedBtn: TextView
    internal var warpBusy = false

    // Routing sheet
    internal lateinit var routingSubPages: Map<String, View>
    internal lateinit var routingTileVpn: TextView
    internal lateinit var routingTileDirect: TextView
    internal lateinit var routingTileAuto: TextView
    internal lateinit var syncCountsView: TextView
    internal lateinit var syncBtn: TextView
    internal lateinit var cloudSyncCheck: CheckBox
    internal lateinit var autohostlistCheck: CheckBox
    internal lateinit var autoListBtn: TextView
    internal lateinit var customVpnEdit: EditText
    internal lateinit var customDirectEdit: EditText
    internal lateinit var subnetsEdit: EditText
    internal lateinit var vpnDnsEdit: EditText
    internal lateinit var smartDnsEdit: EditText
    internal var smartDnsPresetPills = mutableListOf<Pair<String, TextView>>()

    // Apps sheet
    internal lateinit var appModeButtons: MutableList<TextView>
    internal lateinit var appSearchInput: EditText
    internal lateinit var appCountLabel: TextView
    internal lateinit var showSystemAppsCheck: CheckBox
    internal lateinit var appsListView: ListView
    internal var allApps = listOf<AppEntry>()
    internal var filteredApps = listOf<AppEntry>()
    internal lateinit var appsAdapter: AppsAdapter

    // AI sheet
    internal lateinit var aiSubPages: Map<String, View>
    internal lateinit var aiCardActions: LinearLayout
    internal lateinit var aiInputTailQuery: EditText
    internal lateinit var aiBtnResolveTail: TextView
    internal lateinit var aiBtnDiagnose: TextView
    internal lateinit var aiSwitchEnabled: CheckBox
    internal lateinit var aiSwitchCloudSync: CheckBox
    internal lateinit var aiProviderChips: MutableList<TextView>
    internal lateinit var aiInputApiKey: EditText
    internal lateinit var aiInputBaseUrl: EditText
    internal lateinit var aiInputModel: EditText
    internal lateinit var aiBtnFetchModels: TextView
    internal lateinit var aiBtnTestAi: TextView
    internal lateinit var aiBtnSaveConfig: TextView
    internal lateinit var aiPromptSelector: MutableList<TextView>
    internal lateinit var aiInputPrompt: EditText
    internal lateinit var aiBtnSavePrompt: TextView
    internal lateinit var aiBtnResetPrompt: TextView
    internal var aiCurrentPromptType = 0

    // Logs sheet
    internal lateinit var logsSubPages: Map<String, View>
    internal lateinit var diagBar: TextView
    internal lateinit var logsView: TextView

    // Panel sheet live refs
    private var panelStatusChip: TextView? = null
    private var panelStatusDesc: TextView? = null
    private var panelOpenBtn: TextView? = null

    // Settings sheet live refs
    private var settingsHideChk: CheckBox? = null
    private var settingsMotionChk: CheckBox? = null
    private var settingsLearnChk: CheckBox? = null
    private var settingsSyncChk: CheckBox? = null

    // 1s UI uptime ticker (runs only while started & connected)
    private val uiHandler = Handler(Looper.getMainLooper())
    private var pendingRestartRunnable: Runnable? = null
    private val timerTick = object : Runnable {
        override fun run() {
            if (!isUiAlive()) return
            if (TunnelState.state == "connected") {
                renderState()
            }
            uiHandler.postDelayed(this, 1000L)
        }
    }

    internal fun startStoneFloaters() {
        if (!prefs.spaceMotionEnabled || stoneFloaters.isEmpty()) {
            stopStoneFloaters(resetOffsets = true)
            return
        }
        if (stoneAnimator?.isRunning == true) return
        stoneAnimStartMs = android.os.SystemClock.uptimeMillis()
        stoneAnimator = android.animation.ValueAnimator.ofFloat(0f, 1f).apply {
            duration = 10_000L
            repeatCount = android.animation.ValueAnimator.INFINITE
            interpolator = android.view.animation.LinearInterpolator()
            addUpdateListener {
                if (!prefs.spaceMotionEnabled) {
                    stopStoneFloaters(resetOffsets = true)
                    return@addUpdateListener
                }
                val tSec = (android.os.SystemClock.uptimeMillis() - stoneAnimStartMs) / 1000f
                val density = resources.displayMetrics.density
                for (i in 0 until stoneFloaters.size) {
                    val f = stoneFloaters[i]
                    val phase = (tSec / f.periodSec) * (2f * Math.PI.toFloat()) + f.phaseRad
                    val dy = kotlin.math.sin(phase) * f.ampDp * density
                    f.apply(dy)
                }
            }
            start()
        }
    }

    internal fun stopStoneFloaters(resetOffsets: Boolean) {
        stoneAnimator?.cancel()
        stoneAnimator = null
        if (resetOffsets) {
            for (i in 0 until stoneFloaters.size) {
                stoneFloaters[i].apply(0f)
            }
        }
    }

    private var pendingStartMode: String = ""

    private val vpnPrepareLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { res ->
        if (res.resultCode == Activity.RESULT_OK) {
            if (pendingStartMode == "warp") startWarpVpnService() else startVpnService()
        } else {
            toast("Разрешите VPN-подключение в системе")
        }
        pendingStartMode = ""
    }

    private val notifPermLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        prefs = ZGuardPrefs(this)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS)
            != PackageManager.PERMISSION_GRANTED
        ) {
            notifPermLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
        }

        val root = FrameLayout(this).apply {
            setBackgroundColor(Color.BLACK)
        }

        spaceBackdrop = SpaceBackdropView(this)
        root.addView(spaceBackdrop, FrameLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.MATCH_PARENT
        ))

        val navBottomFill = View(this).apply {
            setBackgroundColor(Color.WHITE)
        }
        root.addView(navBottomFill, FrameLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            0,
            Gravity.BOTTOM
        ))

        val sceneView = buildSpaceScene()
        root.addView(sceneView, FrameLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.MATCH_PARENT
        ))

        // Build all cached monochrome sheet views once so edits & state survive open/close
        routingSheetView = buildRoutingTab()
        profilesSheetView = buildProfilesSheet()
        appsSheetView = buildAppsTab()
        aiSheetView = buildAiTab()
        logsSheetView = buildLogsTab()
        settingsSheetView = buildSettingsSheet()
        panelSheetView = buildPanelSheet()

        spaceSheet = SpaceSheet(this) {
            renderState()
        }
        root.addView(spaceSheet, FrameLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.MATCH_PARENT
        ))

        setContentView(root)

        WindowCompat.setDecorFitsSystemWindows(window, false)
        WindowInsetsControllerCompat(window, root).apply {
            isAppearanceLightStatusBars = false
            isAppearanceLightNavigationBars = true
        }
        ViewCompat.setOnApplyWindowInsetsListener(root) { _, windowInsets ->
            val sys = windowInsets.getInsets(
                WindowInsetsCompat.Type.systemBars() or WindowInsetsCompat.Type.displayCutout()
            )
            val ime = windowInsets.getInsets(WindowInsetsCompat.Type.ime())
            val imeVisible = windowInsets.isVisible(WindowInsetsCompat.Type.ime())
            val navLp = navBottomFill.layoutParams as FrameLayout.LayoutParams
            navLp.height = if (sys.bottom > 0) sys.bottom + 2 else 0
            navBottomFill.layoutParams = navLp
            sceneView.setPadding(sys.left, sys.top, sys.right, sys.bottom)
            spaceSheet.applyInsets(sys.bottom, ime.bottom, imeVisible)
            windowInsets
        }

        onBackPressedDispatcher.addCallback(this, object : OnBackPressedCallback(true) {
            override fun handleOnBackPressed() {
                if (::spaceSheet.isInitialized && spaceSheet.isOpen) {
                    spaceSheet.close()
                } else {
                    isEnabled = false
                    onBackPressedDispatcher.onBackPressed()
                }
            }
        })

        refreshProfilesUi()
        refreshSyncCountsFromDisk()
        loadInstalledAppsAsync()
        renderState()
    }

    override fun onStart() {
        super.onStart()
        TunnelState.listener = { runOnUiThread { if (isUiAlive()) renderState() } }
        spaceBackdrop.setRunning(true)
        spacePlanet.setRunning(true)
        spacePowerBlob.setRunning(true)
        startStoneFloaters()
        uiHandler.removeCallbacks(timerTick)
        uiHandler.postDelayed(timerTick, 1000L)
        renderState()
    }

    override fun onStop() {
        TunnelState.listener = null
        uiHandler.removeCallbacks(timerTick)
        stopStoneFloaters(resetOffsets = false)
        spaceBackdrop.setRunning(false)
        spacePlanet.setRunning(false)
        spacePowerBlob.setRunning(false)
        super.onStop()
    }

    override fun onDestroy() {
        pendingRestartRunnable?.let { uiHandler.removeCallbacks(it) }
        pendingRestartRunnable = null
        uiHandler.removeCallbacks(timerTick)
        stopStoneFloaters(resetOffsets = false)
        try {
            activeDialog?.dismiss()
        } catch (_: Exception) {
        }
        activeDialog = null
        bgExec.shutdownNow()
        netExec.shutdownNow()
        aiSaveExec.shutdownNow()
        super.onDestroy()
    }

    @Suppress("DEPRECATION")
    override fun onTrimMemory(level: Int) {
        super.onTrimMemory(level)
        if (level >= ComponentCallbacks2.TRIM_MEMORY_RUNNING_LOW || level == ComponentCallbacks2.TRIM_MEMORY_UI_HIDDEN) {
            iconCache.evictAll()
        }
    }

    internal fun appVersion(): String = try {
        packageManager.getPackageInfo(packageName, 0).versionName ?: "3.0.3"
    } catch (_: Exception) {
        "3.0.3"
    }

    internal fun openSheet(name: String, tab: String = "") {
        val animateTab = spaceSheet.isOpen && spaceSheet.currentName == name
        when (name) {
            "routing" -> {
                val active = tab.ifBlank { "overview" }
                spaceSheet.setTitleAndSubtitle(
                    "Маршруты",
                    if (prefs.routingMode == "full") "Весь IPv4-трафик через WireGuard" else "Умная (списки) и Smart DNS"
                )
                spaceSheet.setTabs(
                    listOf("overview" to "Обзор", "lists" to "Списки", "dns" to "Smart DNS"),
                    active
                ) { next -> openSheet("routing", next) }
                showRoutingSubTab(active, animate = animateTab)
                spaceSheet.setContent(routingSheetView)
                refreshSmartDnsPresetHighlights()
                refreshSyncCountsFromDisk()
            }
            "profiles" -> {
                spaceSheet.setTitleAndSubtitle("Профили и WARP", "VPS (zguard://) · Cloudflare WARP")
                spaceSheet.setTabs(null, "") {}
                refreshProfilesUi()
                refreshWarpUi(animate = false)
                spaceSheet.setContent(profilesSheetView)
            }
            "apps" -> {
                spaceSheet.setTitleAndSubtitle("Приложения", "Раздельный туннель Android")
                spaceSheet.setTabs(null, "") {}
                refreshAppModeButtons()
                spaceSheet.setContent(appsSheetView)
            }
            "ai" -> {
                val active = tab.ifBlank { "helper" }
                val cfg = prefs.getAIConfig()
                spaceSheet.setTitleAndSubtitle(
                    "ИИ-агент",
                    if (cfg.enabled) "${cfg.provider} · ${cfg.model}" else "Отключён"
                )
                spaceSheet.setTabs(
                    listOf("helper" to "Помощник", "settings" to "Провайдер"),
                    active
                ) { next -> openSheet("ai", next) }
                showAiSubTab(active, animate = animateTab)
                spaceSheet.setContent(aiSheetView)
                refreshAiTab()
            }
            "journal" -> {
                val active = tab.ifBlank { "logs" }
                spaceSheet.setTitleAndSubtitle("Журнал и DPI", "Диагностика gotatun и autohostlist")
                spaceSheet.setTabs(
                    listOf("logs" to "Журнал", "dpi" to "Автообучение"),
                    active
                ) { next -> openSheet("journal", next) }
                showLogsSubTab(active, animate = animateTab)
                spaceSheet.setContent(logsSheetView)
                renderState()
            }
            "settings" -> {
                spaceSheet.setTitleAndSubtitle("Настройки", "Z-Guard Space v${appVersion()} · Android")
                spaceSheet.setTabs(null, "") {}
                syncSettingsSheetChecks()
                spaceSheet.setContent(settingsSheetView)
            }
            "panel" -> {
                spaceSheet.setTitleAndSubtitle("Панель сервера", "Доступна только внутри туннеля")
                spaceSheet.setTabs(null, "") {}
                updatePanelSheetStatus()
                spaceSheet.setContent(panelSheetView)
            }
        }
        spaceSheet.open(name, tab)
    }

    private fun buildSettingsSheet(): ScrollView {
        val scroll = ScrollView(this)
        val col = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(18), dp(12), dp(18), dp(26))
        }
        scroll.addView(col)

        fun toggleCard(title: String, desc: String, initial: Boolean, onChange: (Boolean) -> Unit): CheckBox {
            val card = cardLayout()
            val cb = CheckBox(this).apply {
                text = title
                textSize = sp(12.5f)
                typeface = Typeface.DEFAULT_BOLD
                setTextColor(ZColors.T1)
                buttonTintList = ColorStateList.valueOf(ZColors.T1)
                isChecked = initial
                setOnCheckedChangeListener { _, isChecked -> onChange(isChecked) }
                makeDpadFocusable(this)
            }
            card.addView(cb)
            card.addView(TextView(this).apply {
                text = desc
                textSize = sp(10.8f)
                setTextColor(ZColors.T2)
            }, lpMatch(1, 0))
            col.addView(card, lpMatch(0, 8))
            return cb
        }

        settingsHideChk = toggleCard(
            "Скрывать адрес и имя профиля",
            "Приватность на главном экране и в списке профилей",
            prefs.hideProfileDetails
        ) { checked ->
            prefs.hideProfileDetails = checked
            renderState()
            refreshProfilesUi()
        }
        settingsMotionChk = toggleCard(
            "Анимация звёзд и планеты",
            "Выключите для экономии заряда батареи",
            prefs.spaceMotionEnabled
        ) { checked ->
            prefs.spaceMotionEnabled = checked
            if (checked) startStoneFloaters() else stopStoneFloaters(resetOffsets = true)
            renderState()
        }
        settingsLearnChk = toggleCard(
            "Автообучение (autohostlist)",
            "Автоматически переносить DPI-заблокированные домены в VPN",
            prefs.autohostlistEnabled
        ) { checked ->
            if (prefs.autohostlistEnabled != checked) {
                prefs.autohostlistEnabled = checked
                if (::autohostlistCheck.isInitialized) autohostlistCheck.isChecked = checked
                if (TunnelState.state == "connected" || TunnelState.state == "connecting") {
                    applyRestartIfRunning("Автообучение ${if (checked) "включено" else "выключено"}")
                }
            }
        }
        settingsSyncChk = toggleCard(
            "Автосинхронизация с панели",
            "Подгружать списки и подсети с /sub/<token> при подключении",
            prefs.cloudSync
        ) { checked ->
            if (prefs.cloudSync != checked) {
                prefs.cloudSync = checked
                if (::cloudSyncCheck.isInitialized) cloudSyncCheck.isChecked = checked
                if (TunnelState.state == "connected" || TunnelState.state == "connecting") {
                    applyRestartIfRunning("Автосинхронизация ${if (checked) "включена" else "выключена"}")
                }
            }
        }

        val quickRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        quickRow.addView(actionButton("Журнал и DPI", false) { openSheet("journal", "logs") },
            LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply { rightMargin = dp(5) })
        quickRow.addView(actionButton("Панель сервера", false) { openSheet("panel") },
            LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply { leftMargin = dp(5) })
        col.addView(quickRow, lpMatch(4, 10))

        return scroll
    }

    private fun syncSettingsSheetChecks() {
        settingsHideChk?.isChecked = prefs.hideProfileDetails
        settingsMotionChk?.isChecked = prefs.spaceMotionEnabled
        settingsLearnChk?.isChecked = prefs.autohostlistEnabled
        settingsSyncChk?.isChecked = prefs.cloudSync
    }

    private fun buildPanelSheet(): ScrollView {
        val scroll = ScrollView(this)
        val col = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(18), dp(12), dp(18), dp(26))
        }
        scroll.addView(col)

        val card = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            background = boxBg(ZColors.SURFACE, ZColors.BORDER, 1, 18)
            setPadding(dp(14), dp(13), dp(14), dp(13))
        }
        val info = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
        }
        info.addView(TextView(this).apply {
            text = "http://10.66.66.1:8080"
            textSize = sp(13f)
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(ZColors.T1)
        })
        panelStatusDesc = TextView(this).apply {
            text = "Сначала подключите VPN."
            textSize = sp(11f)
            setTextColor(ZColors.T2)
        }
        info.addView(panelStatusDesc)
        panelStatusChip = TextView(this).apply {
            text = "ОФФЛАЙН"
            textSize = 9f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(ZColors.T1)
            background = boxBg(Color.parseColor("#DDDDDD"), Color.TRANSPARENT, 0, 999)
            setPadding(dp(8), dp(4), dp(8), dp(4))
        }
        card.addView(info)
        card.addView(panelStatusChip)
        col.addView(card, lpMatch(0, 10))

        val row = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        val copyBtn = actionButton("Копировать", false) {
            val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
            cm.setPrimaryClip(ClipData.newPlainText("Z-Guard Panel", "http://10.66.66.1:8080"))
            toast("Адрес скопирован")
        }
        panelOpenBtn = actionButton("Подключить", true) {
            if (TunnelState.state == "connected") {
                try {
                    startActivity(Intent(Intent.ACTION_VIEW, Uri.parse("http://10.66.66.1:8080")))
                } catch (_: Exception) {
                    toast("Не удалось открыть браузер")
                }
            } else {
                spaceSheet.close()
                onConnectToggle()
            }
        }
        row.addView(copyBtn, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply { rightMargin = dp(5) })
        row.addView(panelOpenBtn, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply { leftMargin = dp(5) })
        col.addView(row)
        return scroll
    }

    internal fun updatePanelSheetStatus() {
        val online = TunnelState.state == "connected"
        panelStatusDesc?.text = if (online) "Туннель активен — панель доступна." else "Сначала подключите VPN."
        panelStatusChip?.apply {
            text = if (online) "ОНЛАЙН" else "ОФФЛАЙН"
            setTextColor(if (online) Color.WHITE else ZColors.T1)
            background = boxBg(if (online) ZColors.T1 else Color.parseColor("#DDDDDD"), Color.TRANSPARENT, 0, 999)
        }
        panelOpenBtn?.text = if (online) "Открыть" else "Подключить"
    }

    internal inner class AppsAdapter : BaseAdapter() {
        override fun getCount(): Int = filteredApps.size
        override fun getItem(pos: Int): AppEntry = filteredApps[pos]
        override fun getItemId(pos: Int): Long = pos.toLong()

        override fun getView(pos: Int, convertView: View?, parent: ViewGroup?): View {
            val row: LinearLayout
            val iconView: ImageView
            val titleView: TextView
            val pkgView: TextView
            val chkView: CheckBox

            if (convertView == null) {
                row = LinearLayout(this@MainActivity).apply {
                    orientation = LinearLayout.HORIZONTAL
                    gravity = Gravity.CENTER_VERTICAL
                    background = boxBg(ZColors.SURFACE, ZColors.BORDER, 1, 14)
                    setPadding(dp(11), dp(9), dp(10), dp(9))
                }
                iconView = ImageView(this@MainActivity).apply {
                    layoutParams = LinearLayout.LayoutParams(dp(34), dp(34)).apply { rightMargin = dp(11) }
                }
                val textCol = LinearLayout(this@MainActivity).apply {
                    orientation = LinearLayout.VERTICAL
                    layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
                }
                titleView = TextView(this@MainActivity).apply {
                    textSize = sp(13f)
                    typeface = Typeface.DEFAULT_BOLD
                    setTextColor(ZColors.T1)
                    maxLines = 1
                    ellipsize = TextUtils.TruncateAt.END
                }
                pkgView = TextView(this@MainActivity).apply {
                    textSize = sp(10.5f)
                    typeface = Typeface.MONOSPACE
                    setTextColor(ZColors.T2)
                    maxLines = 1
                    ellipsize = TextUtils.TruncateAt.END
                }
                textCol.addView(titleView)
                textCol.addView(pkgView)

                chkView = CheckBox(this@MainActivity).apply {
                    buttonTintList = ColorStateList.valueOf(ZColors.T1)
                    isFocusable = false
                    isClickable = false
                }
                row.addView(iconView)
                row.addView(textCol)
                row.addView(chkView)
                row.tag = arrayOf(iconView, titleView, pkgView, chkView)
                makeDpadFocusable(row)
            } else {
                row = convertView as LinearLayout
                @Suppress("UNCHECKED_CAST")
                val h = row.tag as Array<Any>
                iconView = h[0] as ImageView
                titleView = h[1] as TextView
                pkgView = h[2] as TextView
                chkView = h[3] as CheckBox
            }

            val item = getItem(pos)
            titleView.text = item.label
            pkgView.text = item.pkg
            val selected = prefs.appPackages.contains(item.pkg)
            chkView.isChecked = selected
            row.background = boxBg(
                if (selected) Color.WHITE else ZColors.SURFACE,
                if (selected) ZColors.T1 else ZColors.BORDER,
                if (selected) 2 else 1,
                14
            )

            val cached = iconCache.get(item.pkg)
            iconView.tag = item.pkg
            if (cached != null) {
                iconView.setImageDrawable(cached)
            } else {
                iconView.setImageResource(R.drawable.ic_tab_apps)
                runLocalBg {
                    val dr = try { item.info.loadIcon(packageManager) } catch (_: Exception) { null }
                    if (dr != null) {
                        iconCache.put(item.pkg, dr)
                        runOnUiThread {
                            if (isUiAlive() && iconView.tag == item.pkg) iconView.setImageDrawable(dr)
                        }
                    }
                }
            }

            row.setOnClickListener {
                val next = prefs.appPackages
                if (next.contains(item.pkg)) next.remove(item.pkg) else next.add(item.pkg)
                prefs.appPackages = next
                refreshAppModeButtons()
                notifyDataSetChanged()
            }
            return row
        }
    }

    internal fun pasteFromClipboard(input: EditText) {
        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
        val txt = try {
            val clip = cm?.primaryClip
            if (clip != null && clip.itemCount > 0) {
                clip.getItemAt(0)?.coerceToText(this)?.toString()?.trim().orEmpty()
            } else {
                ""
            }
        } catch (_: Exception) {
            ""
        }
        if (txt.isEmpty()) {
            toast("Буфер обмена пуст")
            return
        }
        input.setText(txt)
    }

    internal fun saveProfileFromInput(input: EditText) {
        val raw = input.text.toString().trim()
        val parsed = try {
            JSONObject(ZGuardNative.decodeProfile(raw).orEmpty())
        } catch (_: Exception) {
            null
        }
        if (parsed == null || !parsed.optBoolean("ok", false)) {
            toast(parsed?.optString("error", "Некорректная ссылка zguard://") ?: "Некорректная ссылка zguard://")
            return
        }
        val p = SavedProfile(
            name = parsed.optString("name", "Z-Guard"),
            endpoint = parsed.optString("endpoint", ""),
            port = parsed.optInt("port", 51820),
            transport = parsed.optString("transport", "icmp_cgnat"),
            link = raw,
            listsUrl = parsed.optString("lists_url", "")
        )
        prefs.saveProfile(p)
        cachedProfileLink = ""
        cachedProfileJson = null
        refreshProfilesUi()
        renderState()
        toast("Профиль «${p.name}» сохранён")
    }

    internal fun applyRestartIfRunning(msg: String) {
        pendingRestartRunnable?.let { uiHandler.removeCallbacks(it) }
        pendingRestartRunnable = null
        if (TunnelState.state == "connected" || TunnelState.state == "connecting") {
            val canRestart = (prefs.warpMode || prefs.activeLink.isNotEmpty()) && VpnService.prepare(this) == null
            if (canRestart) {
                toast("$msg — переподключаем туннель…")
                val r = Runnable {
                    pendingRestartRunnable = null
                    if (!isUiAlive()) return@Runnable
                    if (TunnelState.state != "connected" && TunnelState.state != "connecting") return@Runnable
                    if (!prefs.warpMode && prefs.activeLink.isEmpty()) return@Runnable
                    if (VpnService.prepare(this) != null) return@Runnable
                    val intent = Intent(this, ZGuardVpnService::class.java).apply {
                        if (prefs.warpMode) {
                            action = ZGuardVpnService.ACTION_START_WARP
                        } else {
                            action = ZGuardVpnService.ACTION_RESTART
                            putExtra(ZGuardVpnService.EXTRA_LINK, prefs.activeLink)
                        }
                    }
                    try {
                        ContextCompat.startForegroundService(this, intent)
                    } catch (e: Exception) {
                        toast("Не удалось перезапустить VPN: ${e.message ?: e}")
                    }
                }
                pendingRestartRunnable = r
                uiHandler.postDelayed(r, 350L)
            } else {
                toast(msg)
            }
        } else {
            toast(msg)
        }
        renderState()
    }

    internal fun onConnectToggle() {
        pendingRestartRunnable?.let { uiHandler.removeCallbacks(it) }
        pendingRestartRunnable = null
        if (TunnelState.state == "connected" || TunnelState.state == "connecting") {
            try {
                startService(Intent(this, ZGuardVpnService::class.java).apply {
                    action = ZGuardVpnService.ACTION_STOP
                })
            } catch (e: Exception) {
                toast("Не удалось остановить VPN: ${e.message ?: e}")
            }
            return
        }
        if (prefs.warpMode) {
            prepareAndStartWarp()
            return
        }
        if (prefs.activeLink.isEmpty()) {
            toast("Сначала добавьте профиль или выберите WARP (Easy)")
            openSheet("profiles")
            return
        }
        prepareAndStart()
    }

    internal fun prepareAndStartWarp() {
        pendingStartMode = "warp"
        val prep = VpnService.prepare(this)
        if (prep != null) vpnPrepareLauncher.launch(prep) else startWarpVpnService()
    }

    internal fun startWarpVpnService() {
        val intent = Intent(this, ZGuardVpnService::class.java).apply {
            action = ZGuardVpnService.ACTION_START_WARP
        }
        try {
            ContextCompat.startForegroundService(this, intent)
        } catch (e: Exception) {
            toast("Не удалось запустить WARP: ${e.message ?: e}")
        }
    }

    internal fun prepareAndStart() {
        pendingStartMode = "vps"
        val prep = VpnService.prepare(this)
        if (prep != null) vpnPrepareLauncher.launch(prep) else startVpnService()
    }

    internal fun startVpnService() {
        val intent = Intent(this, ZGuardVpnService::class.java).apply {
            action = ZGuardVpnService.ACTION_START
            putExtra(ZGuardVpnService.EXTRA_LINK, prefs.activeLink)
        }
        try {
            ContextCompat.startForegroundService(this, intent)
        } catch (e: Exception) {
            toast("Не удалось запустить VPN: ${e.message ?: e}")
        }
    }

    internal fun setCustomDomainText(isDirect: Boolean, text: String) {
        if (isDirect) {
            if (::customDirectEdit.isInitialized) customDirectEdit.setText(text)
        } else {
            if (::customVpnEdit.isInitialized) customVpnEdit.setText(text)
        }
    }
}
