package ru.zguard.app

import android.Manifest
import android.app.Activity
import android.app.UiModeManager
import android.content.ClipData
import android.content.ClipboardManager
import android.content.ComponentCallbacks2
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.content.res.ColorStateList
import android.content.res.Configuration
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.Drawable
import android.graphics.drawable.GradientDrawable
import android.graphics.drawable.RippleDrawable
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.text.Editable
import android.text.InputType
import android.text.TextUtils
import android.text.TextWatcher
import android.util.LruCache
import android.view.Gravity
import android.view.MotionEvent
import android.view.View
import android.view.ViewGroup
import android.view.animation.DecelerateInterpolator
import android.widget.*
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.core.view.ViewCompat
import androidx.core.view.WindowCompat
import androidx.core.view.WindowInsetsCompat
import androidx.core.view.WindowInsetsControllerCompat
import org.json.JSONArray
import org.json.JSONObject
import java.util.concurrent.Executors

object ZColors {
    val BG = Color.parseColor("#0F1012")
    val TOPBAR = Color.parseColor("#131417")
    val NAV = Color.parseColor("#131417")
    val SURFACE = Color.parseColor("#181A1D")
    val ELEVATED = Color.parseColor("#212428")
    val INPUT = Color.parseColor("#101214")
    val LOG_BG = Color.parseColor("#101214")
    val BORDER = Color.argb(18, 255, 255, 255)
    val BORDER_STRONG = Color.argb(36, 255, 255, 255)
    val T1 = Color.parseColor("#EFEFF1")
    val T2 = Color.parseColor("#9EA3AD")
    val T3 = Color.parseColor("#6E737D")
    val BRAND = Color.parseColor("#10E07A")
    val BRAND_HOVER = Color.parseColor("#28EB8B")
    val BRAND_PRESS = Color.parseColor("#0BC469")
    val BRAND_INK = Color.parseColor("#09110D")
    val BRAND_FOCUS = Color.argb(140, 16, 224, 122)
    val WARN = Color.parseColor("#E5A93C")
    val ERR = Color.parseColor("#E55353")
    val STATUS_ON = Color.parseColor("#2AD67E")
    val STATUS_WAIT = Color.parseColor("#E5A93C")
    val STATUS_OFF = Color.parseColor("#E55C58")
}

data class AppEntry(val label: String, val pkg: String, val info: ApplicationInfo)

class MainActivity : AppCompatActivity() {

    private lateinit var prefs: ZGuardPrefs
    private val bgExec = Executors.newFixedThreadPool(2)
    private val iconCache = LruCache<String, Drawable>(160)

    private var activeTab = 0
    private val tabContainers = mutableListOf<View>()
    private val navItems = mutableListOf<Triple<LinearLayout, ImageView, TextView>>()
    private val navIndicators = mutableListOf<View>()

    private lateinit var topBar: LinearLayout
    private lateinit var bottomNav: LinearLayout

    // Topbar
    private lateinit var topStatusPill: TextView
    private lateinit var topTransportBadge: TextView

    // Tab 0 (Туннель)
    private lateinit var heroCard: LinearLayout
    private lateinit var heroStatusBadge: TextView
    private lateinit var heroPingPill: TextView
    private lateinit var heroProfileName: TextView
    private lateinit var heroEndpointText: TextView
    private lateinit var connectBtn: LinearLayout
    private lateinit var connectBtnIcon: ImageView
    private lateinit var connectBtnLabel: TextView
    private lateinit var metricRxVal: TextView
    private lateinit var metricRxSub: TextView
    private lateinit var metricTxVal: TextView
    private lateinit var metricTxSub: TextView
    private lateinit var metricTransportVal: TextView
    private lateinit var metricRoutingVal: TextView
    private lateinit var transportButtons: MutableList<TextView>
    private lateinit var transportHint: TextView
    private lateinit var profilesListContainer: LinearLayout
    private lateinit var linkInput: EditText

    // Tab 1 (Маршруты)
    private lateinit var routeModeButtons: MutableList<TextView>
    private lateinit var routeModeDesc: TextView
    private lateinit var syncCountsView: TextView
    private lateinit var syncBtn: TextView
    private lateinit var cloudSyncCheck: CheckBox
    private lateinit var autohostlistCheck: CheckBox
    private lateinit var autoListBtn: TextView
    private lateinit var customVpnEdit: EditText
    private lateinit var customDirectEdit: EditText
    private lateinit var subnetsEdit: EditText
    private lateinit var vpnDnsEdit: EditText
    private lateinit var smartDnsEdit: EditText

    // Tab 2 (Приложения)
    private lateinit var appModeButtons: MutableList<TextView>
    private lateinit var appSearchInput: EditText
    private lateinit var appCountLabel: TextView
    private lateinit var appsListView: ListView
    private var allApps = listOf<AppEntry>()
    private var filteredApps = listOf<AppEntry>()
    private lateinit var appsAdapter: AppsAdapter

    // Tab 3 (Журнал)
    private lateinit var diagBar: TextView
    private lateinit var logsView: TextView

    private val vpnPrepareLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { res ->
        if (res.resultCode == Activity.RESULT_OK) startVpnService()
        else toast("Разрешите VPN-подключение в системе")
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

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(ZColors.BG)
            layoutParams = ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT
            )
        }

        topBar = buildTopBar()
        root.addView(topBar)
        root.addView(dividerView())

        val bodyFrame = FrameLayout(this).apply {
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                0,
                1f
            )
        }

        val t0 = buildTunnelTab()
        val t1 = buildRoutingTab()
        val t2 = buildAppsTab()
        val t3 = buildLogsTab()
        tabContainers.addAll(listOf(t0, t1, t2, t3))
        tabContainers.forEachIndexed { idx, v ->
            v.visibility = if (idx == 0) View.VISIBLE else View.GONE
            bodyFrame.addView(v, FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT
            ))
        }
        root.addView(bodyFrame)
        root.addView(dividerView())
        bottomNav = buildBottomNav()
        root.addView(bottomNav)

        setContentView(root)

        WindowCompat.setDecorFitsSystemWindows(window, false)
        WindowInsetsControllerCompat(window, root).apply {
            isAppearanceLightStatusBars = false
            isAppearanceLightNavigationBars = false
        }
        ViewCompat.setOnApplyWindowInsetsListener(root) { _, windowInsets ->
            val sys = windowInsets.getInsets(
                WindowInsetsCompat.Type.systemBars() or WindowInsetsCompat.Type.displayCutout()
            )
            val ime = windowInsets.getInsets(WindowInsetsCompat.Type.ime())
            val imeVisible = windowInsets.isVisible(WindowInsetsCompat.Type.ime())
            topBar.setPadding(dp(16), sys.top + dp(10), dp(16), dp(10))
            bottomNav.visibility = if (imeVisible) View.GONE else View.VISIBLE
            bottomNav.setPadding(dp(6), dp(6), dp(6), sys.bottom + dp(6))
            root.setPadding(sys.left, 0, sys.right, if (imeVisible) ime.bottom else 0)
            windowInsets
        }

        selectTab(0)
        refreshProfilesUi()
        refreshSyncCountsFromDisk()
        loadInstalledAppsAsync()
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

    override fun onDestroy() {
        bgExec.shutdownNow()
        super.onDestroy()
    }

    override fun onTrimMemory(level: Int) {
        super.onTrimMemory(level)
        if (level >= ComponentCallbacks2.TRIM_MEMORY_RUNNING_LOW || level == ComponentCallbacks2.TRIM_MEMORY_UI_HIDDEN) {
            iconCache.evictAll()
        }
    }

    private fun dp(v: Int): Int = (v * resources.displayMetrics.density).toInt()

    private fun isTvMode(): Boolean {
        val um = getSystemService(Context.UI_MODE_SERVICE) as UiModeManager
        return um.currentModeType == Configuration.UI_MODE_TYPE_TELEVISION
    }

    private fun makeDpadFocusable(view: View): View {
        view.isFocusable = true
        view.isFocusableInTouchMode = false
        view.onFocusChangeListener = View.OnFocusChangeListener { v, hasFocus ->
            if (hasFocus && (isTvMode() || !v.isInTouchMode)) {
                v.foreground = boxBg(Color.TRANSPARENT, ZColors.BRAND, 2, 12)
                v.elevation = dp(6).toFloat()
            } else {
                v.foreground = null
                v.elevation = 0f
            }
        }
        return view
    }

    private fun attachPressFeedback(view: View) {
        view.setOnTouchListener { v, event ->
            when (event.actionMasked) {
                MotionEvent.ACTION_DOWN ->
                    v.animate().scaleX(0.97f).scaleY(0.97f).alpha(0.92f).setDuration(80).start()
                MotionEvent.ACTION_UP, MotionEvent.ACTION_CANCEL ->
                    v.animate().scaleX(1f).scaleY(1f).alpha(1f).setDuration(120).start()
            }
            false
        }
    }

    private fun linkHorizontalFocus(vararg views: View) {
        for (i in views.indices) {
            if (views[i].id == View.NO_ID) views[i].id = View.generateViewId()
        }
        for (i in views.indices) {
            if (i > 0) views[i].nextFocusLeftId = views[i - 1].id
            if (i < views.size - 1) views[i].nextFocusRightId = views[i + 1].id
        }
    }

    private fun boxBg(
        fill: Int,
        strokeColor: Int = ZColors.BORDER,
        strokeDp: Int = 1,
        radiusDp: Int = 12
    ) = GradientDrawable().apply {
        setColor(fill)
        cornerRadius = dp(radiusDp).toFloat()
        if (strokeDp > 0 && strokeColor != Color.TRANSPARENT) {
            setStroke(dp(strokeDp), strokeColor)
        }
    }

    private fun rippleDrawable(
        fill: Int,
        strokeColor: Int = ZColors.BORDER,
        radiusDp: Int = 10
    ): Drawable {
        val content = boxBg(fill, strokeColor, 1, radiusDp)
        return RippleDrawable(ColorStateList.valueOf(Color.argb(45, 255, 255, 255)), content, content)
    }

    private fun dividerView(): View = View(this).apply {
        setBackgroundColor(ZColors.BORDER)
        layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 1)
    }

    private fun cardLayout(): LinearLayout = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        setPadding(dp(16), dp(14), dp(16), dp(16))
        background = boxBg(ZColors.SURFACE, ZColors.BORDER, 1, 12)
    }

    private fun sectionTitle(txt: String): TextView = TextView(this).apply {
        text = txt
        textSize = 12f
        typeface = Typeface.DEFAULT_BOLD
        setTextColor(ZColors.T2)
        letterSpacing = 0.04f
    }

    private fun darkInput(hintText: String, minLinesCount: Int = 1, mono: Boolean = false): EditText =
        EditText(this).apply {
            hint = hintText
            setHintTextColor(ZColors.T3)
            setTextColor(ZColors.T1)
            textSize = if (mono) 12.5f else 13.5f
            if (mono) typeface = Typeface.MONOSPACE
            background = boxBg(ZColors.INPUT, ZColors.BORDER, 1, 10)
            setPadding(dp(12), dp(10), dp(12), dp(10))
            if (minLinesCount > 1) {
                minLines = minLinesCount
                maxLines = 8
                gravity = Gravity.TOP or Gravity.START
                inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE
            } else {
                isSingleLine = true
            }
        }

    private fun actionButton(
        label: String,
        primary: Boolean = false,
        onClick: () -> Unit
    ): TextView = TextView(this).apply {
        text = label
        textSize = 13.5f
        typeface = Typeface.DEFAULT_BOLD
        gravity = Gravity.CENTER
        setTextColor(if (primary) ZColors.BRAND_INK else ZColors.T1)
        background = if (primary) {
            rippleDrawable(ZColors.BRAND, Color.TRANSPARENT, 10)
        } else {
            rippleDrawable(ZColors.ELEVATED, ZColors.BORDER_STRONG, 10)
        }
        setPadding(dp(14), dp(11), dp(14), dp(11))
        isClickable = true
        isFocusable = true
        setOnClickListener { onClick() }
        makeDpadFocusable(this)
        attachPressFeedback(this)
    }

    private fun lpMatch(topDp: Int = 0, bottomDp: Int = 0): LinearLayout.LayoutParams =
        LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT
        ).apply {
            topMargin = dp(topDp)
            bottomMargin = dp(bottomDp)
        }

    private fun buildTopBar(): LinearLayout {
        val bar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setBackgroundColor(ZColors.TOPBAR)
            setPadding(dp(16), dp(10), dp(16), dp(10))
            layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
        }

        val logo = ImageView(this).apply {
            setImageResource(R.drawable.ic_zguard_logo)
            layoutParams = LinearLayout.LayoutParams(dp(30), dp(30))
        }
        bar.addView(logo)

        val titleCol = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(10), 0, 0, 0)
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
        }
        titleCol.addView(TextView(this).apply {
            text = "Z-GUARD"
            textSize = 16f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(ZColors.T1)
            letterSpacing = 0.05f
        })
        titleCol.addView(TextView(this).apply {
            val ver = try {
                packageManager.getPackageInfo(packageName, 0).versionName ?: "2.0.1"
            } catch (_: Exception) {
                "2.0.1"
            }
            text = "v$ver • gotatun • Hybrid Obfs"
            textSize = 11f
            setTextColor(ZColors.T3)
        })
        bar.addView(titleCol)

        topTransportBadge = TextView(this).apply {
            textSize = 11f
            typeface = Typeface.DEFAULT_BOLD
            setPadding(dp(8), dp(4), dp(8), dp(4))
            background = boxBg(ZColors.ELEVATED, ZColors.BORDER, 1, 7)
            setTextColor(ZColors.T2)
        }
        bar.addView(topTransportBadge, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.WRAP_CONTENT,
            ViewGroup.LayoutParams.WRAP_CONTENT
        ).apply { rightMargin = dp(6) })

        topStatusPill = TextView(this).apply {
            textSize = 11f
            typeface = Typeface.DEFAULT_BOLD
            setPadding(dp(9), dp(4), dp(9), dp(4))
        }
        bar.addView(topStatusPill)
        return bar
    }

    private fun buildBottomNav(): LinearLayout {
        val nav = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            setBackgroundColor(ZColors.NAV)
            setPadding(dp(6), dp(6), dp(6), dp(8))
            layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
        }
        val items = listOf(
            R.drawable.ic_tab_shield to "Туннель",
            R.drawable.ic_tab_route to "Маршруты",
            R.drawable.ic_tab_apps to "Приложения",
            R.drawable.ic_tab_logs to "Журнал"
        )
        items.forEachIndexed { idx, (iconRes, label) ->
            val btn = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                gravity = Gravity.CENTER
                setPadding(dp(4), dp(6), dp(4), dp(6))
                layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
                isClickable = true
                isFocusable = true
                setOnClickListener { selectTab(idx) }
                makeDpadFocusable(this)
                attachPressFeedback(this)
            }
            val indicator = View(this).apply {
                setBackgroundColor(ZColors.BRAND)
                layoutParams = LinearLayout.LayoutParams(dp(20), dp(2)).apply {
                    gravity = Gravity.CENTER_HORIZONTAL
                    bottomMargin = dp(3)
                }
            }
            val iv = ImageView(this).apply {
                setImageResource(iconRes)
                layoutParams = LinearLayout.LayoutParams(dp(21), dp(21))
            }
            val tv = TextView(this).apply {
                text = label
                textSize = 11f
                gravity = Gravity.CENTER
                setPadding(0, dp(3), 0, 0)
            }
            btn.addView(indicator)
            btn.addView(iv)
            btn.addView(tv)
            navIndicators += indicator
            navItems += Triple(btn, iv, tv)
            nav.addView(btn)
        }
        linkHorizontalFocus(*navItems.map { it.first }.toTypedArray())
        return nav
    }

    private fun selectTab(idx: Int) {
        val dir = when {
            idx > activeTab -> 1
            idx < activeTab -> -1
            else -> 0
        }
        activeTab = idx
        tabContainers.forEachIndexed { i, v ->
            v.animate().cancel()
            if (i == idx) {
                v.visibility = View.VISIBLE
                v.alpha = 0f
                v.translationX = dir * dp(24).toFloat()
                v.animate()
                    .alpha(1f)
                    .translationX(0f)
                    .setDuration(180)
                    .setInterpolator(DecelerateInterpolator())
                    .start()
            } else {
                v.visibility = View.GONE
                v.alpha = 1f
                v.translationX = 0f
            }
        }
        navItems.forEachIndexed { i, (wrap, iv, tv) ->
            val on = i == idx
            wrap.background = if (on) boxBg(ZColors.ELEVATED, ZColors.BORDER_STRONG, 1, 10) else null
            iv.imageTintList = ColorStateList.valueOf(if (on) ZColors.BRAND else ZColors.T3)
            tv.setTextColor(if (on) ZColors.T1 else ZColors.T3)
            tv.typeface = if (on) Typeface.DEFAULT_BOLD else Typeface.DEFAULT
            navIndicators[i].visibility = if (on) View.VISIBLE else View.INVISIBLE
        }
        if (idx == 1) refreshSyncCountsFromDisk()
    }

    private fun buildTunnelTab(): ScrollView {
        val scroll = ScrollView(this)
        val col = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(14), dp(14), dp(14), dp(22))
        }
        scroll.addView(col)

        // Hero card
        heroCard = cardLayout()
        val heroTop = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        heroStatusBadge = TextView(this).apply {
            textSize = 12f
            typeface = Typeface.DEFAULT_BOLD
            setPadding(dp(10), dp(4), dp(10), dp(4))
        }
        heroPingPill = TextView(this).apply {
            textSize = 12f
            typeface = Typeface.DEFAULT_BOLD
            setPadding(dp(9), dp(4), dp(9), dp(4))
            background = boxBg(ZColors.ELEVATED, ZColors.BORDER, 1, 7)
            setTextColor(ZColors.T2)
        }
        heroTop.addView(heroStatusBadge)
        heroTop.addView(View(this), LinearLayout.LayoutParams(0, 1, 1f))
        heroTop.addView(heroPingPill)
        heroCard.addView(heroTop)

        heroProfileName = TextView(this).apply {
            textSize = 19f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(ZColors.T1)
        }
        heroCard.addView(heroProfileName, lpMatch(12, 0))

        heroEndpointText = TextView(this).apply {
            textSize = 12.5f
            setTextColor(ZColors.T2)
        }
        heroCard.addView(heroEndpointText, lpMatch(2, 14))

        // Big Power CTA
        connectBtn = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER
            setPadding(dp(16), dp(14), dp(16), dp(14))
            isClickable = true
            isFocusable = true
            setOnClickListener { onConnectToggle() }
            makeDpadFocusable(this)
        }
        connectBtn.background = rippleDrawable(ZColors.BRAND, Color.TRANSPARENT, 11)
        connectBtnIcon = ImageView(this).apply {
            setImageResource(R.drawable.ic_power)
            imageTintList = ColorStateList.valueOf(ZColors.BRAND_INK)
            layoutParams = LinearLayout.LayoutParams(dp(20), dp(20)).apply { rightMargin = dp(8) }
        }
        connectBtnLabel = TextView(this).apply {
            textSize = 15f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(ZColors.BRAND_INK)
            letterSpacing = 0.04f
        }
        connectBtn.addView(connectBtnIcon)
        connectBtn.addView(connectBtnLabel)
        attachPressFeedback(connectBtn)
        heroCard.addView(connectBtn, lpMatch(0, 14))

        // Metrics 2x2 grid
        val row1 = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        val (rxBox, rxV, rxS) = buildMetricTile("↓ СКАЧАНО")
        val (txBox, txV, txS) = buildMetricTile("↑ ОТДАНО")
        metricRxVal = rxV; metricRxSub = rxS
        metricTxVal = txV; metricTxSub = txS
        row1.addView(rxBox, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply { rightMargin = dp(5) })
        row1.addView(txBox, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply { leftMargin = dp(5) })
        heroCard.addView(row1, lpMatch(0, 8))

        val row2 = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        val (trBox, trV, _) = buildMetricTile("ТРАНСПОРТ")
        val (rtBox, rtV, _) = buildMetricTile("МАРШРУТИЗАЦИЯ")
        metricTransportVal = trV
        metricRoutingVal = rtV
        row2.addView(trBox, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply { rightMargin = dp(5) })
        row2.addView(rtBox, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply { leftMargin = dp(5) })
        heroCard.addView(row2)

        col.addView(heroCard, lpMatch(0, 12))

        // Transport card
        val trCard = cardLayout()
        trCard.addView(sectionTitle("ТРАНСПОРТ ОБФУСКАЦИИ"), lpMatch(0, 8))
        val trSegWrap = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            background = boxBg(ZColors.INPUT, ZColors.BORDER, 1, 10)
            setPadding(dp(4), dp(4), dp(4), dp(4))
        }
        transportButtons = mutableListOf()
        val trOpts = listOf("" to "Из профиля", "icmp_cgnat" to "ICMP CGNAT", "udp_wgobfs" to "UDP wgobfs")
        trOpts.forEach { (key, label) ->
            val b = TextView(this).apply {
                id = View.generateViewId()
                text = label
                textSize = 12f
                gravity = Gravity.CENTER
                setPadding(dp(4), dp(9), dp(4), dp(9))
                isClickable = true
                setOnClickListener {
                    prefs.transportOverride = key
                    refreshTransportButtons()
                    renderState()
                    if (TunnelState.state == "connected") {
                        toast("Транспорт изменён — переподключитесь для применения")
                    }
                }
                makeDpadFocusable(this)
                attachPressFeedback(this)
            }
            transportButtons += b
            trSegWrap.addView(b, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        }
        trCard.addView(trSegWrap)
        linkHorizontalFocus(*transportButtons.toTypedArray())
        connectBtn.nextFocusDownId = transportButtons[0].id
        transportHint = TextView(this).apply {
            text = "Гибридный сервер Z-Guard принимает ICMP и UDP одновременно — можно переключать прямо в клиенте."
            textSize = 11.5f
            setTextColor(ZColors.T3)
        }
        trCard.addView(transportHint, lpMatch(8, 0))
        col.addView(trCard, lpMatch(0, 12))
        refreshTransportButtons()

        // Profiles & import card
        val profCard = cardLayout()
        profCard.addView(sectionTitle("ПРОФИЛИ И ИМПОРТ (zguard://)"), lpMatch(0, 8))

        profilesListContainer = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        profCard.addView(profilesListContainer)

        linkInput = darkInput("Вставьте ссылку zguard://...", 2, true).apply {
            setText(prefs.activeLink)
        }
        profCard.addView(linkInput, lpMatch(8, 8))

        val btnRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        val pasteBtn = actionButton("Из буфера", false) { pasteFromClipboard() }
        val saveBtn = actionButton("Сохранить профиль", true) { saveProfileFromInput() }
        btnRow.addView(pasteBtn, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply { rightMargin = dp(5) })
        btnRow.addView(saveBtn, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply { leftMargin = dp(5) })
        linkHorizontalFocus(pasteBtn, saveBtn)
        profCard.addView(btnRow)

        col.addView(profCard)
        return scroll
    }

    private fun buildMetricTile(title: String): Triple<LinearLayout, TextView, TextView> {
        val box = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = boxBg(ZColors.INPUT, ZColors.BORDER, 1, 10)
            setPadding(dp(11), dp(9), dp(11), dp(9))
        }
        val t = TextView(this).apply {
            text = title
            textSize = 10f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(ZColors.T3)
            letterSpacing = 0.05f
        }
        val v = TextView(this).apply {
            text = "—"
            textSize = 14f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(ZColors.T1)
        }
        val s = TextView(this).apply {
            text = ""
            textSize = 11f
            setTextColor(ZColors.T2)
        }
        box.addView(t)
        box.addView(v, lpMatch(2, 0))
        box.addView(s)
        return Triple(box, v, s)
    }

    private fun refreshTransportButtons() {
        val keys = listOf("", "icmp_cgnat", "udp_wgobfs")
        val cur = prefs.transportOverride
        transportButtons.forEachIndexed { idx, b ->
            val on = keys[idx] == cur
            b.background = if (on) boxBg(ZColors.ELEVATED, ZColors.BORDER_STRONG, 1, 8) else null
            b.setTextColor(if (on) ZColors.T1 else ZColors.T2)
            b.typeface = if (on) Typeface.DEFAULT_BOLD else Typeface.DEFAULT
        }
    }

    private fun buildRoutingTab(): ScrollView {
        val scroll = ScrollView(this)
        val col = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(14), dp(14), dp(14), dp(22))
        }
        scroll.addView(col)

        // Mode card
        val modeCard = cardLayout()
        modeCard.addView(sectionTitle("РЕЖИМ МАРШРУТИЗАЦИИ"), lpMatch(0, 8))
        val segWrap = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            background = boxBg(ZColors.INPUT, ZColors.BORDER, 1, 10)
            setPadding(dp(4), dp(4), dp(4), dp(4))
        }
        routeModeButtons = mutableListOf()
        val modes = listOf("electrovelik" to "Умная (списки)", "full" to "Весь трафик")
        modes.forEach { (key, label) ->
            val b = TextView(this).apply {
                text = label
                textSize = 13f
                gravity = Gravity.CENTER
                setPadding(dp(6), dp(10), dp(6), dp(10))
                isClickable = true
                setOnClickListener {
                    prefs.routingMode = key
                    refreshRouteModeButtons()
                }
                makeDpadFocusable(this)
                attachPressFeedback(this)
            }
            routeModeButtons += b
            segWrap.addView(b, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        }
        modeCard.addView(segWrap)
        routeModeDesc = TextView(this).apply {
            textSize = 12f
            setTextColor(ZColors.T2)
        }
        modeCard.addView(routeModeDesc, lpMatch(8, 0))
        col.addView(modeCard, lpMatch(0, 12))
        refreshRouteModeButtons()

        // Cloud Sync card
        val syncCard = cardLayout()
        syncCard.addView(sectionTitle("ОБЛАЧНАЯ СИНХРОНИЗАЦИЯ С ПАНЕЛЬЮ"), lpMatch(0, 8))
        cloudSyncCheck = CheckBox(this).apply {
            text = "Автосинхронизация списков с панели (/sub/<token>)"
            textSize = 13f
            setTextColor(ZColors.T1)
            buttonTintList = ColorStateList.valueOf(ZColors.BRAND)
            isChecked = prefs.cloudSync
            setOnCheckedChangeListener { _, isChecked -> prefs.cloudSync = isChecked }
            attachPressFeedback(this)
        }
        syncCard.addView(cloudSyncCheck)

        // --- Автообучение (autohostlist) ---
        autohostlistCheck = CheckBox(this).apply {
            text = "Автообучение (autohostlist)"
            textSize = 13f
            setTextColor(ZColors.T1)
            buttonTintList = ColorStateList.valueOf(ZColors.BRAND)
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
        syncCard.addView(autohostlistCheck, lpMatch(2, 0))
        syncCard.addView(TextView(this).apply {
            text = "Неизвестные иностранные домены проверяются напрямую (198.19.x.x): при DPI-блоке домен автоматически попадает в автосписок и уходит через VPN."
            textSize = 11.5f
            setTextColor(ZColors.T3)
        }, lpMatch(0, 8))

        autoListBtn = actionButton("Автосписок (autohostlist)", false) { showAutoHostListDialog() }
        syncCard.addView(autoListBtn, lpMatch(0, 8))

        syncCountsView = TextView(this).apply {
            textSize = 12f
            setTextColor(ZColors.T2)
        }
        syncCard.addView(syncCountsView, lpMatch(6, 10))

        syncBtn = actionButton("Синхронизировать с панелью сейчас", false) { syncNow() }
        syncCard.addView(syncBtn)
        col.addView(syncCard, lpMatch(0, 12))

        // Lists & DNS editors
        val edCard = cardLayout()
        edCard.addView(sectionTitle("СВОИ ДОМЕНЫ И ПОДСЕТИ"), lpMatch(0, 8))

        edCard.addView(TextView(this).apply {
            text = "Мои домены в VPN (по одному в строке)"
            textSize = 12f; setTextColor(ZColors.T2)
        })
        customVpnEdit = darkInput("youtube.com\ndiscord.com", 3, true).apply {
            setText(prefs.customVpnDomains)
        }
        edCard.addView(customVpnEdit, lpMatch(4, 10))

        edCard.addView(TextView(this).apply {
            text = "Мои домены напрямую (мимо VPN)"
            textSize = 12f; setTextColor(ZColors.T2)
        })
        customDirectEdit = darkInput("vk.com\nyandex.ru", 3, true).apply {
            setText(prefs.customDirectDomains)
        }
        edCard.addView(customDirectEdit, lpMatch(4, 10))

        val subHead = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        subHead.addView(TextView(this).apply {
            text = "Подсети через VPN (CIDR)"
            textSize = 12f; setTextColor(ZColors.T2)
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
        })
        val presetSubBtn = TextView(this).apply {
            text = "+ Telegram / Discord"
            textSize = 11.5f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(ZColors.BRAND_INK)
            setPadding(dp(8), dp(4), dp(8), dp(4))
            background = rippleDrawable(ZColors.BRAND, Color.TRANSPARENT, 7)
            isClickable = true
            isFocusable = true
            setOnClickListener {
                val cur = subnetsEdit.text.toString().lines().map { it.trim() }.filter { it.isNotEmpty() }.toMutableSet()
                cur.addAll(ZGuardPrefs.DEFAULT_TG_DC_SUBNETS)
                subnetsEdit.setText(cur.joinToString("\n"))
                toast("Добавлены подсети Telegram и Discord")
            }
            makeDpadFocusable(this)
            attachPressFeedback(this)
        }
        subHead.addView(presetSubBtn)
        edCard.addView(subHead)

        subnetsEdit = darkInput("149.154.160.0/20", 4, true).apply {
            setText(prefs.subnetsText)
        }
        edCard.addView(subnetsEdit, lpMatch(6, 10))

        val dnsRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        val leftDns = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        leftDns.addView(TextView(this).apply { text = "VPN DNS"; textSize = 11.5f; setTextColor(ZColors.T2) })
        vpnDnsEdit = darkInput("1.1.1.1", 1, true).apply { setText(prefs.vpnDns) }
        leftDns.addView(vpnDnsEdit, lpMatch(4, 0))

        val rightDns = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        rightDns.addView(TextView(this).apply { text = "Smart DNS (опц.)"; textSize = 11.5f; setTextColor(ZColors.T2) })
        smartDnsEdit = darkInput("dns.comss.one", 1, true).apply { setText(prefs.smartDns) }
        rightDns.addView(smartDnsEdit, lpMatch(4, 0))

        dnsRow.addView(leftDns, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply { rightMargin = dp(5) })
        dnsRow.addView(rightDns, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply { leftMargin = dp(5) })
        edCard.addView(dnsRow, lpMatch(0, 14))

        val applyBtn = actionButton("Сохранить и применить маршруты", true) { saveRoutingAndApply() }
        edCard.addView(applyBtn)

        col.addView(edCard)
        return scroll
    }

    private fun refreshRouteModeButtons() {
        val isFull = prefs.routingMode == "full"
        routeModeButtons.forEachIndexed { idx, b ->
            val on = (idx == 0 && !isFull) || (idx == 1 && isFull)
            b.background = if (on) boxBg(ZColors.ELEVATED, ZColors.BORDER_STRONG, 1, 8) else null
            b.setTextColor(if (on) ZColors.T1 else ZColors.T2)
            b.typeface = if (on) Typeface.DEFAULT_BOLD else Typeface.DEFAULT
        }
        routeModeDesc.text = if (isFull) {
            "Весь IPv4-трафик (и DNS) идёт через WireGuard-туннель на VPS."
        } else {
            "РФ-сайты, банки и игры идут напрямую с телефона; заблокированные домены и подсети — через VPN (Fake-IP)."
        }
    }

    private fun buildAppsTab(): LinearLayout {
        val col = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(14), dp(14), dp(14), dp(10))
        }

        val topCard = cardLayout()
        topCard.addView(sectionTitle("РАЗДЕЛЬНЫЙ ТУННЕЛЬ ПО ПРИЛОЖЕНИЯМ"), lpMatch(0, 8))

        val segWrap = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            background = boxBg(ZColors.INPUT, ZColors.BORDER, 1, 10)
            setPadding(dp(4), dp(4), dp(4), dp(4))
        }
        appModeButtons = mutableListOf()
        listOf("exclude" to "Исключить выбранные", "only" to "Только выбранные").forEach { (key, label) ->
            val b = TextView(this).apply {
                text = label
                textSize = 12.5f
                gravity = Gravity.CENTER
                setPadding(dp(4), dp(9), dp(4), dp(9))
                isClickable = true
                setOnClickListener {
                    prefs.appSplitMode = key
                    refreshAppModeButtons()
                }
                makeDpadFocusable(this)
                attachPressFeedback(this)
            }
            appModeButtons += b
            segWrap.addView(b, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        }
        topCard.addView(segWrap, lpMatch(0, 8))

        appSearchInput = darkInput("Поиск по названию или пакету…").apply {
            addTextChangedListener(object : TextWatcher {
                override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
                override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {}
                override fun afterTextChanged(s: Editable?) { filterApps(s?.toString().orEmpty()) }
            })
        }
        topCard.addView(appSearchInput, lpMatch(0, 8))

        val actRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        val ruBtn = actionButton("Авто РФ-банки/сервисы", false) { selectRuDefaultsApps() }
        val clrBtn = actionButton("Сбросить", false) {
            prefs.appPackages = mutableSetOf()
            refreshAppModeButtons()
            appsAdapter.notifyDataSetChanged()
        }
        val applyAppsBtn = actionButton("Применить", true) { applyRestartIfRunning("Список приложений применён") }
        actRow.addView(ruBtn, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1.5f).apply { rightMargin = dp(4) })
        actRow.addView(clrBtn, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 0.9f).apply { rightMargin = dp(4) })
        actRow.addView(applyAppsBtn, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        topCard.addView(actRow, lpMatch(0, 6))

        appCountLabel = TextView(this).apply {
            textSize = 11.5f
            setTextColor(ZColors.T2)
        }
        topCard.addView(appCountLabel)
        col.addView(topCard, lpMatch(0, 10))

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

    private fun refreshAppModeButtons() {
        val isOnly = prefs.appSplitMode == "only"
        appModeButtons.forEachIndexed { idx, b ->
            val on = (idx == 0 && !isOnly) || (idx == 1 && isOnly)
            b.background = if (on) boxBg(ZColors.ELEVATED, ZColors.BORDER_STRONG, 1, 8) else null
            b.setTextColor(if (on) ZColors.T1 else ZColors.T2)
            b.typeface = if (on) Typeface.DEFAULT_BOLD else Typeface.DEFAULT
        }
        val cnt = prefs.appPackages.size
        appCountLabel.text = if (isOnly) {
            if (cnt == 0) "Ничего не выбрано (при 0 работает весь трафик)"
            else "VPN работает ТОЛЬКО для выбранных: $cnt"
        } else {
            "Исключено из VPN (идут напрямую): $cnt"
        }
    }

    private fun buildLogsTab(): LinearLayout {
        val col = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(14), dp(14), dp(14), dp(12))
        }

        val topCard = cardLayout()
        topCard.addView(sectionTitle("ДИАГНОСТИКА И ЖУРНАЛ"), lpMatch(0, 6))
        diagBar = TextView(this).apply {
            textSize = 12f
            typeface = Typeface.MONOSPACE
            setTextColor(ZColors.T2)
        }
        topCard.addView(diagBar, lpMatch(0, 10))

        val row = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        val copyBtn = actionButton("Копировать логи", false) {
            val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
            cm.setPrimaryClip(ClipData.newPlainText("Z-Guard Logs", TunnelState.logs))
            toast("Логи скопированы")
        }
        val clearBtn = actionButton("Очистить экран", false) {
            logsView.text = "Ожидание новых записей…"
        }
        row.addView(copyBtn, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply { rightMargin = dp(5) })
        row.addView(clearBtn, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply { leftMargin = dp(5) })
        topCard.addView(row)
        col.addView(topCard, lpMatch(0, 10))

        val logScroll = ScrollView(this).apply {
            background = boxBg(ZColors.LOG_BG, ZColors.BORDER, 1, 12)
            setPadding(dp(12), dp(10), dp(12), dp(10))
            layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f)
        }
        logsView = TextView(this).apply {
            textSize = 11.5f
            typeface = Typeface.MONOSPACE
            setTextColor(ZColors.T2)
            setTextIsSelectable(true)
        }
        logScroll.addView(logsView)
        col.addView(logScroll)
        return col
    }

    private fun loadInstalledAppsAsync() {
        bgExec.execute {
            val pm = packageManager
            val loaded = pm.getInstalledApplications(PackageManager.GET_META_DATA)
                .filter { (it.flags and ApplicationInfo.FLAG_SYSTEM) == 0 && it.packageName != packageName }
                .map { AppEntry(pm.getApplicationLabel(it).toString(), it.packageName, it) }
                .sortedWith(compareByDescending<AppEntry> { prefs.appPackages.contains(it.pkg) }.thenBy { it.label.lowercase() })
            runOnUiThread {
                allApps = loaded
                filterApps(appSearchInput.text?.toString().orEmpty())
            }
        }
    }

    private fun filterApps(query: String) {
        val q = query.trim().lowercase()
        filteredApps = if (q.isEmpty()) allApps else allApps.filter {
            it.label.lowercase().contains(q) || it.pkg.lowercase().contains(q)
        }
        appsAdapter.notifyDataSetChanged()
    }

    private fun selectRuDefaultsApps() {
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

    inner class AppsAdapter : BaseAdapter() {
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
                    background = boxBg(ZColors.SURFACE, ZColors.BORDER, 1, 12)
                    setPadding(dp(12), dp(10), dp(12), dp(10))
                }
                iconView = ImageView(this@MainActivity).apply {
                    layoutParams = LinearLayout.LayoutParams(dp(36), dp(36)).apply { rightMargin = dp(12) }
                }
                val textCol = LinearLayout(this@MainActivity).apply {
                    orientation = LinearLayout.VERTICAL
                    layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
                }
                titleView = TextView(this@MainActivity).apply {
                    textSize = 14f
                    typeface = Typeface.DEFAULT_BOLD
                    setTextColor(ZColors.T1)
                    maxLines = 1
                    ellipsize = TextUtils.TruncateAt.END
                }
                pkgView = TextView(this@MainActivity).apply {
                    textSize = 11f
                    setTextColor(ZColors.T3)
                    maxLines = 1
                    ellipsize = TextUtils.TruncateAt.END
                }
                textCol.addView(titleView)
                textCol.addView(pkgView)

                chkView = CheckBox(this@MainActivity).apply {
                    buttonTintList = ColorStateList.valueOf(ZColors.BRAND)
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
                if (selected) ZColors.ELEVATED else ZColors.SURFACE,
                if (selected) ZColors.BORDER_STRONG else ZColors.BORDER,
                1,
                12
            )

            val cached = iconCache.get(item.pkg)
            iconView.tag = item.pkg
            if (cached != null) {
                iconView.setImageDrawable(cached)
            } else {
                iconView.setImageResource(R.drawable.ic_tab_apps)
                bgExec.execute {
                    val dr = try { item.info.loadIcon(packageManager) } catch (_: Exception) { null }
                    if (dr != null) {
                        iconCache.put(item.pkg, dr)
                        runOnUiThread {
                            if (iconView.tag == item.pkg) iconView.setImageDrawable(dr)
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

    private fun pasteFromClipboard() {
        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        val txt = cm.primaryClip?.getItemAt(0)?.coerceToText(this)?.toString()?.trim().orEmpty()
        if (txt.isEmpty()) {
            toast("Буфер обмена пуст")
            return
        }
        linkInput.setText(txt)
        saveProfileFromInput()
    }

    private fun saveProfileFromInput() {
        val raw = linkInput.text.toString().trim()
        val parsed = JSONObject(ZGuardNative.decodeProfile(raw))
        if (!parsed.optBoolean("ok", false)) {
            toast(parsed.optString("error", "Некорректная ссылка zguard://"))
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
        refreshProfilesUi()
        renderState()
        toast("Профиль «${p.name}» сохранён")
    }

    private fun refreshProfilesUi() {
        profilesListContainer.removeAllViews()
        val list = prefs.getSavedProfiles()
        val active = prefs.activeLink
        if (list.isEmpty()) {
            profilesListContainer.addView(TextView(this).apply {
                text = "Нет сохранённых профилей. Вставьте ссылку zguard:// из веб-панели."
                textSize = 12f
                setTextColor(ZColors.T3)
            })
            return
        }
        for (p in list) {
            val isAct = p.link == active
            val row = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                background = boxBg(
                    if (isAct) ZColors.ELEVATED else ZColors.INPUT,
                    if (isAct) ZColors.BORDER_STRONG else ZColors.BORDER,
                    1,
                    10
                )
                setPadding(dp(12), dp(9), dp(10), dp(9))
                setOnClickListener {
                    prefs.activeLink = p.link
                    linkInput.setText(p.link)
                    refreshProfilesUi()
                    renderState()
                    toast("Выбран профиль ${p.name}")
                }
            }
            val infoCol = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
            }
            infoCol.addView(TextView(this).apply {
                text = (if (isAct) "● " else "○ ") + p.name
                textSize = 13.5f
                typeface = if (isAct) Typeface.DEFAULT_BOLD else Typeface.DEFAULT
                setTextColor(if (isAct) ZColors.T1 else ZColors.T2)
            })
            infoCol.addView(TextView(this).apply {
                text = "${p.endpoint}:${p.port} • ${p.transport}"
                textSize = 11f
                setTextColor(ZColors.T3)
            })
            row.addView(infoCol)

            val del = TextView(this).apply {
                text = "✕"
                textSize = 13f
                setTextColor(ZColors.T3)
                setPadding(dp(10), dp(4), dp(6), dp(4))
                setOnClickListener {
                    prefs.removeProfile(p.link)
                    linkInput.setText(prefs.activeLink)
                    refreshProfilesUi()
                    renderState()
                }
            }
            row.addView(del)
            profilesListContainer.addView(row, lpMatch(0, 6))
        }
    }

    private fun refreshSyncCountsFromDisk() {
        val raw = ZGuardNative.getListsSummary(filesDir.absolutePath)
        val obj = try { JSONObject(raw) } catch (_: Exception) { null }
        if (obj != null && obj.optBoolean("ok", false)) {
            val v = obj.optInt("vpn_domains", 0)
            val d = obj.optInt("direct_domains", 0)
            val s = obj.optInt("smart_domains", 0)
            val av = obj.optInt("auto_domains", 0)
            val subCnt = obj.optJSONArray("subnets")?.length() ?: 0
            TunnelState.autoDomains = av
            syncCountsView.text =
                "VPN доменов: $v  •  Прямых: $d  •  Smart: $s  •  Автосписок: $av  •  Подсетей с панели: $subCnt"
        } else {
            syncCountsView.text = "Списки пока не загружены — подключатся при входе в туннель"
        }
    }

    private fun fetchAutoDomains(): List<String> {
        val obj = try {
            JSONObject(ZGuardNative.getAutoDomains(filesDir.absolutePath))
        } catch (_: Exception) {
            null
        } ?: return emptyList()
        if (!obj.optBoolean("ok", false)) return emptyList()
        val arr = obj.optJSONArray("domains") ?: JSONArray()
        return (0 until arr.length()).mapNotNull { arr.optString(it).takeIf { s -> s.isNotBlank() } }
    }

    private fun autoActionText(res: JSONObject?, fallback: String): String =
        if (res != null && res.optBoolean("ok", false)) {
            "Осталось в автосписке: ${res.optInt("count", 0)}"
        } else {
            res?.optString("error", fallback)?.ifBlank { fallback } ?: fallback
        }

    private fun smallListAction(label: String, color: Int, onTap: () -> Unit): TextView =
        TextView(this).apply {
            text = label
            textSize = 11.5f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(color)
            setPadding(dp(9), dp(6), dp(9), dp(6))
            background = boxBg(ZColors.ELEVATED, ZColors.BORDER_STRONG, 1, 8)
            isClickable = true
            setOnClickListener { onTap() }
            makeDpadFocusable(this)
            attachPressFeedback(this)
        }

    /** Экран автосписка: просмотр, удаление, очистка, перенос в vpn-domains.txt / direct-dpi.txt. */
    private fun showAutoHostListDialog() {
        val counter = TextView(this).apply {
            textSize = 12f
            setTextColor(ZColors.T2)
        }
        val listWrap = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        val scroll = ScrollView(this).apply {
            isVerticalScrollBarEnabled = true
            addView(listWrap)
        }

        lateinit var dialog: AlertDialog

        fun reload() {
            val domains = fetchAutoDomains()
            counter.text = "Выучено доменов: ${domains.size}"
            listWrap.removeAllViews()
            if (domains.isEmpty()) {
                listWrap.addView(TextView(this).apply {
                    text = "Пока пусто. Домены появятся, когда туннель увидит DPI-блокировку TLS."
                    textSize = 12.5f
                    setTextColor(ZColors.T3)
                    setPadding(dp(4), dp(10), dp(4), dp(10))
                })
                return
            }
            for (dom in domains) {
                val row = LinearLayout(this).apply {
                    orientation = LinearLayout.HORIZONTAL
                    gravity = Gravity.CENTER_VERTICAL
                    background = boxBg(ZColors.SURFACE, ZColors.BORDER, 1, 10)
                    setPadding(dp(10), dp(7), dp(8), dp(7))
                    layoutParams = LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT
                    ).apply { bottomMargin = dp(5) }
                }
                row.addView(TextView(this).apply {
                    text = dom
                    textSize = 12.5f
                    typeface = Typeface.MONOSPACE
                    setTextColor(ZColors.T1)
                    maxLines = 1
                    ellipsize = TextUtils.TruncateAt.MIDDLE
                    layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
                })
                val moveTap: (String, String) -> Unit = { target, okMsg ->
                    val res = try {
                        JSONObject(ZGuardNative.moveAutoDomain(filesDir.absolutePath, dom, target))
                    } catch (_: Exception) {
                        null
                    }
                    toast(autoActionText(res, okMsg))
                    refreshSyncCountsFromDisk()
                    dialog.setTitle("Автосписок (autohostlist.txt) — ${fetchAutoDomains().size}")
                    reload()
                }
                row.addView(
                    smallListAction("→ VPN", ZColors.BRAND) { moveTap("vpn", "Перенесён в vpn-domains.txt") },
                    LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT
                    ).apply { leftMargin = dp(4) }
                )
                row.addView(
                    smallListAction("→ Direct", ZColors.WARN) { moveTap("direct", "Перенесён в direct-dpi.txt") },
                    LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT
                    ).apply { leftMargin = dp(4) }
                )
                row.addView(
                    smallListAction("✕", ZColors.ERR) {
                        val res = try {
                            JSONObject(ZGuardNative.removeAutoDomain(filesDir.absolutePath, dom))
                        } catch (_: Exception) {
                            null
                        }
                        toast(autoActionText(res, "Удалён"))
                        refreshSyncCountsFromDisk()
                        reload()
                    },
                    LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT
                    ).apply { leftMargin = dp(4) }
                )
                makeDpadFocusable(row)
                listWrap.addView(row)
            }
        }
        reload()

        dialog = AlertDialog.Builder(this)
            .setTitle("Автосписок (autohostlist.txt) — ${fetchAutoDomains().size}")
            .setView(LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                addView(counter)
                addView(scroll, LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, dp(340)
                ).apply { topMargin = dp(6) })
            })
            .setNeutralButton("Очистить всё") { _, _ ->
                val res = try {
                    JSONObject(ZGuardNative.clearAutoDomains(filesDir.absolutePath))
                } catch (_: Exception) {
                    null
                }
                toast(autoActionText(res, "Автосписок очищен"))
                refreshSyncCountsFromDisk()
            }
            .setPositiveButton("Закрыть") { d, _ -> d.dismiss() }
            .create()
        dialog.show()
        if (isTvMode()) {
            listWrap.getChildAt(0)?.requestFocus()
        }
    }

    private fun syncNow() {
        val raw = prefs.activeLink
        if (raw.isBlank()) {
            toast("Сначала добавьте профиль zguard://")
            return
        }
        val dec = try { JSONObject(ZGuardNative.decodeProfile(raw)) } catch (_: Exception) { null }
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
        bgExec.execute {
            val resRaw = ZGuardNative.syncListsNow(url, filesDir.absolutePath)
            val res = try { JSONObject(resRaw) } catch (_: Exception) { null }
            runOnUiThread {
                syncBtn.text = "Синхронизировать с панелью сейчас"
                syncBtn.isEnabled = true
                if (res != null && res.optBoolean("ok", false)) {
                    refreshSyncCountsFromDisk()
                    toast("Списки обновлены с панели")
                } else {
                    toast(res?.optString("error", "Ошибка синхронизации") ?: "Ошибка синхронизации")
                }
            }
        }
    }

    private fun saveRoutingAndApply() {
        prefs.customVpnDomains = customVpnEdit.text.toString()
        prefs.customDirectDomains = customDirectEdit.text.toString()
        prefs.subnetsText = subnetsEdit.text.toString()
        prefs.vpnDns = vpnDnsEdit.text.toString()
        prefs.smartDns = smartDnsEdit.text.toString()
        applyRestartIfRunning("Правила маршрутизации сохранены")
    }

    private fun applyRestartIfRunning(msg: String) {
        if (TunnelState.state == "connected" || TunnelState.state == "connecting") {
            toast("$msg — переподключаем туннель…")
            startService(Intent(this, ZGuardVpnService::class.java).apply {
                action = ZGuardVpnService.ACTION_STOP
            })
            heroCard.postDelayed({ prepareAndStart() }, 550)
        } else {
            toast(msg)
        }
        renderState()
    }

    private fun onConnectToggle() {
        if (TunnelState.state == "connected" || TunnelState.state == "connecting") {
            startService(Intent(this, ZGuardVpnService::class.java).apply {
                action = ZGuardVpnService.ACTION_STOP
            })
            return
        }
        val raw = linkInput.text.toString().trim()
        if (raw.isNotEmpty() && raw != prefs.activeLink) {
            saveProfileFromInput()
        }
        if (prefs.activeLink.isEmpty()) {
            toast("Сначала вставьте ссылку zguard://")
            return
        }
        prepareAndStart()
    }

    private fun prepareAndStart() {
        val prep = VpnService.prepare(this)
        if (prep != null) vpnPrepareLauncher.launch(prep) else startVpnService()
    }

    private fun startVpnService() {
        val intent = Intent(this, ZGuardVpnService::class.java).apply {
            action = ZGuardVpnService.ACTION_START
            putExtra(ZGuardVpnService.EXTRA_LINK, prefs.activeLink)
        }
        ContextCompat.startForegroundService(this, intent)
    }

    private fun renderState() {
        val saved = prefs.activeLink
        val dec = if (saved.isNotBlank()) {
            try { JSONObject(ZGuardNative.decodeProfile(saved)) } catch (_: Exception) { null }
        } else null
        val okProf = dec != null && dec.optBoolean("ok", false)
        val tr = prefs.transportOverride.ifBlank { dec?.optString("transport", "icmp_cgnat") ?: "icmp_cgnat" }
        val trLabel = if (tr == "udp_wgobfs") "UDP wgobfs" else "ICMP CGNAT"
        val rtLabel = if (prefs.routingMode == "full") "Весь трафик" else "Умная • Fake-IP"

        topTransportBadge.text = trLabel
        metricTransportVal.text = trLabel
        metricRoutingVal.text = rtLabel

        if (okProf && dec != null) {
            heroProfileName.text = dec.optString("name", "Z-Guard")
            heroEndpointText.text = "${dec.optString("endpoint")}:${dec.optInt("port")}  •  TUN ${dec.optString("address")}/32"
        } else {
            heroProfileName.text = "Профиль не выбран"
            heroEndpointText.text = "Вставьте ссылку zguard:// ниже для подключения"
        }

        heroCard.background = boxBg(ZColors.SURFACE, ZColors.BORDER, 1, 12)
        val neutralPill = boxBg(ZColors.ELEVATED, ZColors.BORDER, 1, 7)

        when (TunnelState.state) {
            "connected" -> {
                topStatusPill.text = "● В сети"
                topStatusPill.setTextColor(ZColors.STATUS_ON)
                topStatusPill.background = neutralPill

                heroStatusBadge.text = "● ПОДКЛЮЧЁН"
                heroStatusBadge.setTextColor(ZColors.STATUS_ON)
                heroStatusBadge.background = neutralPill

                heroPingPill.text = if (TunnelState.pingMs >= 0) "${TunnelState.pingMs} мс" else "— мс"
                heroPingPill.setTextColor(ZColors.T2)

                connectBtnLabel.text = "ОТКЛЮЧИТЬ"
                connectBtnLabel.setTextColor(Color.parseColor("#F2A2A2"))
                connectBtnIcon.imageTintList = ColorStateList.valueOf(Color.parseColor("#F2A2A2"))
                connectBtn.background = rippleDrawable(ZColors.ELEVATED, ZColors.BORDER_STRONG, 11)
            }
            "connecting" -> {
                topStatusPill.text = "◐ Вход…"
                topStatusPill.setTextColor(ZColors.STATUS_WAIT)
                topStatusPill.background = neutralPill

                heroStatusBadge.text = "◐ ПОДКЛЮЧЕНИЕ…"
                heroStatusBadge.setTextColor(ZColors.STATUS_WAIT)
                heroStatusBadge.background = neutralPill
                heroPingPill.text = "…"
                heroPingPill.setTextColor(ZColors.T2)

                connectBtnLabel.text = "ОТМЕНИТЬ"
                connectBtnLabel.setTextColor(ZColors.T1)
                connectBtnIcon.imageTintList = ColorStateList.valueOf(ZColors.T1)
                connectBtn.background = rippleDrawable(ZColors.ELEVATED, ZColors.BORDER_STRONG, 11)
            }
            "error" -> {
                topStatusPill.text = "✕ Ошибка"
                topStatusPill.setTextColor(ZColors.STATUS_OFF)
                topStatusPill.background = neutralPill

                heroStatusBadge.text = "✕ ${TunnelState.error.take(42)}"
                heroStatusBadge.setTextColor(ZColors.STATUS_OFF)
                heroStatusBadge.background = neutralPill
                heroPingPill.text = "—"
                heroPingPill.setTextColor(ZColors.T2)

                connectBtnLabel.text = "ПОВТОРИТЬ"
                connectBtnLabel.setTextColor(ZColors.BRAND_INK)
                connectBtnIcon.imageTintList = ColorStateList.valueOf(ZColors.BRAND_INK)
                connectBtn.background = rippleDrawable(ZColors.BRAND, Color.TRANSPARENT, 11)
            }
            else -> {
                topStatusPill.text = "○ Офлайн"
                topStatusPill.setTextColor(ZColors.T2)
                topStatusPill.background = neutralPill

                heroStatusBadge.text = "○ ОТКЛЮЧЁН"
                heroStatusBadge.setTextColor(ZColors.T2)
                heroStatusBadge.background = neutralPill
                heroPingPill.text = "—"
                heroPingPill.setTextColor(ZColors.T2)

                connectBtnLabel.text = "ПОДКЛЮЧИТЬ"
                connectBtnLabel.setTextColor(ZColors.BRAND_INK)
                connectBtnIcon.imageTintList = ColorStateList.valueOf(ZColors.BRAND_INK)
                connectBtn.background = rippleDrawable(ZColors.BRAND, Color.TRANSPARENT, 11)
            }
        }

        metricRxVal.text = fmtBytes(TunnelState.rxBytes)
        metricRxSub.text = "${fmtBytes(TunnelState.rxSpeedBps)}/с"
        metricTxVal.text = fmtBytes(TunnelState.txBytes)
        metricTxSub.text = "${fmtBytes(TunnelState.txSpeedBps)}/с"

        diagBar.text = "Режим: $rtLabel  |  Fake-IP: ${TunnelState.fakeIpCount}  |  VPN: ${TunnelState.vpnDomains} / Direct: ${TunnelState.directDomains}  |  Обучено: ${TunnelState.autoDomains}"
        logsView.text = TunnelState.logs.ifBlank { "Журнал появится после подключения к туннелю…" }
    }

    private fun fmtBytes(b: Long): String = when {
        b < 1024 -> "$b Б"
        b < 1024 * 1024 -> "${b / 1024} КБ"
        b < 1024L * 1024L * 1024L -> String.format("%.1f МБ", b / (1024.0 * 1024.0))
        else -> String.format("%.2f ГБ", b / (1024.0 * 1024.0 * 1024.0))
    }

    private fun toast(msg: String) {
        Toast.makeText(this, msg, Toast.LENGTH_SHORT).show()
    }
}