package ru.zguard.app

import android.content.res.ColorStateList
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.os.SystemClock
import android.text.TextUtils
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.widget.CheckBox
import android.widget.FrameLayout
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import org.json.JSONObject
import kotlin.math.min

/**
 * Z-Guard Space main scene: exact responsive adaptation of the 390x844 monochrome cosmic mockup,
 * wired to live [TunnelState], [ZGuardPrefs], and [ZGuardNative].
 */
internal fun MainActivity.buildSpaceScene(): FrameLayout {
    val root = FrameLayout(this)

    // Fixed 390x844dp reference scene scaled uniformly to fit any phone/landscape/TV screen
    val refW = dp(390)
    val refH = dp(844)
    val scene = FrameLayout(this).apply {
        clipChildren = false
        clipToPadding = false
    }
    fun placeDp(v: View, x: Int, y: Int, w: Int, h: Int) {
        scene.addView(v, FrameLayout.LayoutParams(dp(w), dp(h)).apply {
            leftMargin = dp(x)
            topMargin = dp(y)
        })
    }
    fun placeWrapDp(v: View, x: Int, y: Int, w: Int) {
        scene.addView(v, FrameLayout.LayoutParams(dp(w), ViewGroup.LayoutParams.WRAP_CONTENT).apply {
            leftMargin = dp(x)
            topMargin = dp(y)
        })
    }

    // 1. Full-width Planet Horizon anchored behind the scaled scene HUD (no black side seams)
    spacePlanet = SpacePlanetView(this)
    val planetBox = FrameLayout(this).apply {
        clipChildren = false
        addView(spacePlanet, FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT))
    }
    root.addView(planetBox, FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(282), Gravity.BOTTOM))

    // Planet HUD overlay
    val hudCol = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        gravity = Gravity.CENTER_HORIZONTAL
    }
    spaceStateBadge = LinearLayout(this).apply {
        orientation = LinearLayout.HORIZONTAL
        gravity = Gravity.CENTER_VERTICAL
        background = GradientDrawable().apply {
            setColor(Color.argb(230, 255, 255, 255))
            cornerRadius = 999f * resources.displayMetrics.density
            setStroke(dp(1), Color.argb(66, 15, 15, 15))
        }
        setPadding(dp(10), dp(3), dp(10), dp(3))
    }
    spaceHudDot = View(this).apply {
        background = GradientDrawable().apply {
            shape = GradientDrawable.OVAL
            setColor(Color.TRANSPARENT)
            setStroke((1.6f * resources.displayMetrics.density).toInt(), Color.parseColor("#0F0F0F"))
        }
    }
    spaceHudStateText = TextView(this).apply {
        text = "ОТКЛЮЧЕНО"
        textSize = 9.5f
        typeface = Typeface.DEFAULT_BOLD
        letterSpacing = 0.08f
        setTextColor(Color.parseColor("#0F0F0F"))
        maxLines = 1
        ellipsize = TextUtils.TruncateAt.END
    }
    spaceStateBadge.addView(spaceHudDot, LinearLayout.LayoutParams(dp(7), dp(7)).apply { rightMargin = dp(6) })
    spaceStateBadge.addView(spaceHudStateText)
    hudCol.addView(spaceStateBadge, LinearLayout.LayoutParams(
        ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT
    ).apply {
        leftMargin = dp(16)
        rightMargin = dp(16)
    })

    spaceTimerText = TextView(this).apply {
        text = "00:00:00"
        textSize = 36f
        typeface = Typeface.DEFAULT_BOLD
        setTextColor(Color.parseColor("#6F6F6F"))
        fontFeatureSettings = "tnum"
        letterSpacing = 0.02f
    }
    hudCol.addView(spaceTimerText, LinearLayout.LayoutParams(
        ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT
    ).apply { topMargin = dp(5) })

    spaceNodeLine = TextView(this).apply {
        text = "Скрыт · АВТО / УМНАЯ · —"
        textSize = 10f
        typeface = Typeface.MONOSPACE
        setTextColor(Color.parseColor("#3A3A3A"))
        maxLines = 1
        ellipsize = TextUtils.TruncateAt.END
        gravity = Gravity.CENTER
    }
    hudCol.addView(spaceNodeLine, LinearLayout.LayoutParams(
        ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
    ).apply {
        topMargin = dp(2)
        leftMargin = dp(18)
        rightMargin = dp(18)
    })

    // 3-column live telemetry stats (explicitly centered inside each 1/3 column)
    val statsRow = LinearLayout(this).apply {
        orientation = LinearLayout.HORIZONTAL
        gravity = Gravity.CENTER_VERTICAL
    }
    fun makeStat(label: String): Pair<LinearLayout, TextView> {
        val c = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER_HORIZONTAL
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
        }
        c.addView(TextView(this).apply {
            text = label
            textSize = 8.2f
            typeface = Typeface.DEFAULT_BOLD
            letterSpacing = 0.06f
            gravity = Gravity.CENTER
            maxLines = 1
            ellipsize = TextUtils.TruncateAt.END
            setTextColor(Color.parseColor("#5B5B5B"))
        }, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
        val valView = TextView(this).apply {
            text = "0.0 Мбит/с"
            textSize = 11.5f
            typeface = Typeface.DEFAULT_BOLD
            gravity = Gravity.CENTER
            setTextColor(Color.parseColor("#0F0F0F"))
            fontFeatureSettings = "tnum"
            maxLines = 1
            ellipsize = TextUtils.TruncateAt.END
        }
        c.addView(valView, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
        return c to valView
    }
    val (dlCol, dlVal) = makeStat("↓ ЗАГРУЗКА")
    val (ulCol, ulVal) = makeStat("↑ ОТДАЧА")
    val (totCol, totVal) = makeStat("ТРАФИК")
    spaceStatDown = dlVal
    spaceStatUp = ulVal
    spaceStatTotal = totVal
    statsRow.addView(dlCol)
    statsRow.addView(ulCol)
    statsRow.addView(totCol)
    hudCol.addView(statsRow, LinearLayout.LayoutParams(
        ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
    ).apply {
        topMargin = dp(11)
        leftMargin = dp(20)
        rightMargin = dp(20)
    })

    // Action mini-pills
    val hudActs = LinearLayout(this).apply {
        orientation = LinearLayout.HORIZONTAL
        gravity = Gravity.CENTER
    }
    fun hudPill(label: String, withDot: Boolean, onTap: () -> Unit): LinearLayout = LinearLayout(this).apply {
        orientation = LinearLayout.HORIZONTAL
        gravity = Gravity.CENTER_VERTICAL
        background = GradientDrawable().apply {
            setColor(Color.argb(16, 15, 15, 15))
            cornerRadius = 999f * resources.displayMetrics.density
            setStroke(1, Color.argb(38, 15, 15, 15))
        }
        setPadding(dp(11), dp(4), dp(11), dp(4))
        isClickable = true
        isFocusable = true
        setOnClickListener { onTap() }
        if (withDot) {
            addView(View(this@buildSpaceScene).apply {
                background = GradientDrawable().apply {
                    shape = GradientDrawable.OVAL
                    setColor(Color.parseColor("#1F1F1F"))
                }
            }, LinearLayout.LayoutParams(dp(5), dp(5)).apply { rightMargin = dp(5) })
        }
        addView(TextView(this@buildSpaceScene).apply {
            text = label
            textSize = 9.5f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(Color.parseColor("#1F1F1F"))
        })
        makeDpadFocusable(this)
        attachPressFeedback(this)
    }
    hudActs.addView(hudPill("Журнал и DPI", true) { openSheet("journal", "logs") }, LinearLayout.LayoutParams(
        ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT
    ).apply { rightMargin = dp(6) })
    hudActs.addView(hudPill("Панель", false) { openSheet("panel") })
    hudCol.addView(hudActs, LinearLayout.LayoutParams(
        ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT
    ).apply { topMargin = dp(10) })
    placeDp(hudCol, 0, 624, 390, 200)

    // 2. Top Profile Pill (center top)
    spaceProfilePill = LinearLayout(this).apply {
        orientation = LinearLayout.HORIZONTAL
        gravity = Gravity.CENTER_VERTICAL
        background = GradientDrawable().apply {
            setColor(Color.argb(215, 20, 20, 22))
            cornerRadius = 999f * resources.displayMetrics.density
            setStroke(1, Color.argb(38, 255, 255, 255))
        }
        setPadding(dp(8), dp(4), dp(5), dp(4))
        isClickable = true
        isFocusable = true
        setOnClickListener { openSheet("profiles") }
        makeDpadFocusable(this, darkSurface = true)
        attachPressFeedback(this)
    }
    val zDot = FrameLayout(this).apply {
        background = GradientDrawable().apply {
            setColor(Color.WHITE)
            cornerRadius = dp(4).toFloat()
        }
    }
    zDot.addView(ImageView(this).apply {
        setImageResource(R.drawable.ic_z_mini)
    }, FrameLayout.LayoutParams(dp(9), dp(9), Gravity.CENTER))
    spaceProfilePill.addView(zDot, LinearLayout.LayoutParams(dp(15), dp(15)).apply { rightMargin = dp(6) })

    spacePillDot = View(this).apply {
        background = GradientDrawable().apply {
            shape = GradientDrawable.OVAL
            setColor(Color.TRANSPARENT)
            setStroke((1.5f * resources.displayMetrics.density).toInt(), Color.WHITE)
        }
    }
    spaceProfilePill.addView(spacePillDot, LinearLayout.LayoutParams(dp(6), dp(6)).apply { rightMargin = dp(6) })

    spacePillText = TextView(this).apply {
        text = "Z-Guard · скрыт"
        textSize = 10f
        typeface = Typeface.MONOSPACE
        setTextColor(Color.argb(235, 255, 255, 255))
        maxLines = 1
        ellipsize = TextUtils.TruncateAt.END
        layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
    }
    spaceProfilePill.addView(spacePillText)

    spaceEyeBtn = ImageView(this).apply {
        setImageResource(if (prefs.hideProfileDetails) R.drawable.ic_eye_off else R.drawable.ic_eye)
        imageTintList = ColorStateList.valueOf(Color.WHITE)
        setPadding(dp(4), dp(4), dp(4), dp(4))
        background = GradientDrawable().apply {
            shape = GradientDrawable.OVAL
            setColor(Color.argb(34, 255, 255, 255))
        }
        isClickable = true
        isFocusable = true
        contentDescription = "Скрыть или показать профиль"
        setOnClickListener {
            prefs.hideProfileDetails = !prefs.hideProfileDetails
            renderState()
            refreshProfilesUi()
            toast(if (prefs.hideProfileDetails) "Адрес сервера скрыт" else "Адрес сервера показан")
        }
        makeDpadFocusable(this, darkSurface = true)
    }
    spaceProfilePill.addView(spaceEyeBtn, LinearLayout.LayoutParams(dp(22), dp(22)).apply { leftMargin = dp(6) })
    placeDp(spaceProfilePill, 82, 16, 224, 32)

    // Helper to keep a button's touch hitbox stationary while only its visuals bob up/down.
    fun makeVisualLayer(parent: FrameLayout): FrameLayout = FrameLayout(this).apply {
        clipChildren = false
        clipToPadding = false
        parent.addView(this, FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT))
    }
    stoneFloaters.clear()

    // 3. Settings Blob (top-right)
    val settingsWrap = FrameLayout(this).apply {
        clipChildren = false
        clipToPadding = false
        isClickable = true
        isFocusable = true
        contentDescription = "Настройки"
        setOnClickListener { openSheet("settings") }
        makeDpadFocusable(this, darkSurface = true)
    }
    val settingsVisual = makeVisualLayer(settingsWrap)
    settingsVisual.addView(
        SpaceBlobView(this, SpaceShapes.SETTINGS, 56f, 48f, Color.WHITE),
        FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT)
    )
    settingsVisual.addView(ImageView(this).apply {
        setImageResource(R.drawable.ic_gear)
    }, FrameLayout.LayoutParams(dp(22), dp(22), Gravity.CENTER))
    attachPressFeedback(settingsWrap, settingsVisual)
    placeDp(settingsWrap, 320, 12, 54, 46)
    stoneFloaters += MainActivity.StoneFloater(ampDp = 2.8f, periodSec = 5.1f, phaseRad = 1.8f) { dy ->
        settingsVisual.translationY = dy
    }

    // 4. Hero Island Blob
    val heroBlob = SpaceBlobView(this, SpaceShapes.HERO, 368f, 300f, Color.WHITE, drawHeroCraters = true)
    placeDp(heroBlob, 8, 66, 368, 294)

    // 5. Transport Segmented Switch (АВТО / ICMP / UDP)
    val protoLabel = TextView(this).apply {
        text = "ТРАНСПОРТ"
        textSize = 7.4f
        typeface = Typeface.DEFAULT_BOLD
        letterSpacing = 0.09f
        setTextColor(Color.parseColor("#737373"))
    }
    placeWrapDp(protoLabel, 66, 88, 180)

    spaceProtoSwitch = SpaceSegSwitch(
        this,
        listOf(
            Triple("", "АВТО", 1f),
            Triple("icmp_cgnat", "ICMP", 1f),
            Triple("udp_wgobfs", "UDP", 1f)
        ),
        textSp = 10.6f
    ) { picked ->
        if (prefs.warpMode) {
            if (picked.isNotEmpty()) {
                toast("В режиме WARP всегда используется UDP")
            }
            spaceProtoSwitch.setSelected("", animate = false)
            return@SpaceSegSwitch
        }
        if (prefs.transportOverride != picked) {
            prefs.transportOverride = picked
            val label = when (picked) {
                "icmp_cgnat" -> "ICMP CGNAT"
                "udp_wgobfs" -> "UDP wgobfs"
                else -> "Авто (из профиля)"
            }
            applyRestartIfRunning("Транспорт: $label")
        }
    }
    placeDp(spaceProtoSwitch, 56, 104, 256, 46)

    // 6. Power Button Blob
    val pwrWrap = FrameLayout(this).apply {
        clipChildren = false
        clipToPadding = false
        isClickable = true
        isFocusable = true
        contentDescription = "Подключить или отключить VPN"
        setOnClickListener { onConnectToggle() }
        makeDpadFocusable(this)
    }
    val powerVisual = makeVisualLayer(pwrWrap)
    spacePowerBlob = SpaceBlobView(
        this, SpaceShapes.POWER, 120f, 120f,
        initialFill = Color.parseColor("#7B7B7B"),
        hasShadow = false,
        isPower = true
    )
    powerVisual.addView(spacePowerBlob, FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT))
    spacePowerIcon = ImageView(this).apply {
        setImageResource(R.drawable.ic_power)
        imageTintList = ColorStateList.valueOf(Color.WHITE)
    }
    powerVisual.addView(spacePowerIcon, FrameLayout.LayoutParams(dp(48), dp(48), Gravity.CENTER))
    attachPressFeedback(pwrWrap, powerVisual)
    placeDp(pwrWrap, 37, 190, 120, 120)

    // 7. Routing Mode Segmented Switch (УМНАЯ / Весь трафик)
    val modeLabel = TextView(this).apply {
        text = "МАРШРУТИЗАЦИЯ"
        textSize = 7.4f
        typeface = Typeface.DEFAULT_BOLD
        letterSpacing = 0.09f
        setTextColor(Color.parseColor("#737373"))
    }
    placeWrapDp(modeLabel, 198, 190, 172)

    spaceModeSwitch = SpaceSegSwitch(
        this,
        listOf(
            Triple("electrovelik", "УМНАЯ", 0.84f),
            Triple("full", "Весь трафик", 1.16f)
        ),
        textSp = 9.8f
    ) { picked ->
        if (prefs.routingMode != picked) {
            prefs.routingMode = picked
            applyRestartIfRunning(if (picked == "full") "Режим: Весь трафик" else "Режим: Умная")
        }
    }
    placeDp(spaceModeSwitch, 191, 206, 176, 50)

    // Hero stone + visual layers of controls sitting on it float together; hitboxes stay fixed!
    stoneFloaters += MainActivity.StoneFloater(ampDp = 3.5f, periodSec = 6.4f, phaseRad = 0f) { dy ->
        heroBlob.translationY = dy
        protoLabel.translationY = dy
        spaceProtoSwitch.setVisualOffsetY(dy)
        powerVisual.translationY = dy
        modeLabel.translationY = dy
        spaceModeSwitch.setVisualOffsetY(dy)
    }

    // 8. Floating Routing Blob + real autohostlist badge (HIDDEN when 0 — fixes mockup hardcoded "6"!)
    val rtWrap = FrameLayout(this).apply {
        clipChildren = false
        clipToPadding = false
        isClickable = true
        isFocusable = true
        contentDescription = "Маршруты"
        setOnClickListener { openSheet("routing", "overview") }
        makeDpadFocusable(this, darkSurface = true)
    }
    val rtVisual = makeVisualLayer(rtWrap)
    rtVisual.addView(
        SpaceBlobView(this, SpaceShapes.ROUTES, 88f, 88f, Color.WHITE),
        FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT)
    )
    val rtCrater = SpaceBlobView(this, SpaceShapes.ROUTES_CRATER, 54f, 54f, Color.parseColor("#7B7B7B"), hasShadow = false)
    val rtInner = FrameLayout(this)
    rtInner.addView(rtCrater, FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT))
    rtInner.addView(ImageView(this).apply {
        setImageResource(R.drawable.ic_routes_tree)
    }, FrameLayout.LayoutParams(dp(24), dp(24), Gravity.CENTER))
    rtVisual.addView(rtInner, FrameLayout.LayoutParams(dp(50), dp(50), Gravity.CENTER))
    spaceAutoBadge = TextView(this).apply {
        text = ""
        textSize = 8.6f
        typeface = Typeface.DEFAULT_BOLD
        gravity = Gravity.CENTER
        setTextColor(Color.WHITE)
        background = GradientDrawable().apply {
            setColor(Color.parseColor("#0F0F0F"))
            cornerRadius = 999f * resources.displayMetrics.density
            setStroke((1.5f * resources.displayMetrics.density).toInt(), Color.WHITE)
        }
        setPadding(dp(4), 0, dp(4), 0)
        visibility = View.GONE // Real count only; never show hardcoded "6"!
    }
    rtVisual.addView(spaceAutoBadge, FrameLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, dp(18), Gravity.TOP or Gravity.END).apply {
        topMargin = dp(14)
        rightMargin = dp(2)
    })
    attachPressFeedback(rtWrap, rtVisual)
    placeDp(rtWrap, 16, 336, 86, 86)
    stoneFloaters += MainActivity.StoneFloater(ampDp = 4.0f, periodSec = 5.3f, phaseRad = 1.1f) { dy ->
        rtVisual.translationY = dy
    }
    val rtCap = TextView(this).apply {
        text = "Маршруты"
        textSize = 9.4f
        typeface = Typeface.DEFAULT_BOLD
        setTextColor(ZColors.LABEL_ON_SPACE)
        gravity = Gravity.CENTER
    }
    placeWrapDp(rtCap, 14, 426, 90)

    // 9. Add Profile (+) Blob
    val addWrap = FrameLayout(this).apply {
        clipChildren = false
        clipToPadding = false
        isClickable = true
        isFocusable = true
        contentDescription = "Профили"
        setOnClickListener { openSheet("profiles") }
        makeDpadFocusable(this, darkSurface = true)
    }
    val addVisual = makeVisualLayer(addWrap)
    addVisual.addView(
        SpaceBlobView(this, SpaceShapes.ADD_PROFILE, 72f, 72f, Color.WHITE),
        FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT)
    )
    addVisual.addView(ImageView(this).apply {
        setImageResource(R.drawable.ic_plus_thick)
    }, FrameLayout.LayoutParams(dp(30), dp(30), Gravity.CENTER))
    attachPressFeedback(addWrap, addVisual)
    placeDp(addWrap, 126, 384, 72, 72)
    stoneFloaters += MainActivity.StoneFloater(ampDp = 4.4f, periodSec = 4.7f, phaseRad = 2.4f) { dy ->
        addVisual.translationY = dy
    }
    val addCap = TextView(this).apply {
        text = "Профиль"
        textSize = 9.4f
        typeface = Typeface.DEFAULT_BOLD
        setTextColor(ZColors.LABEL_ON_SPACE)
        gravity = Gravity.CENTER
    }
    placeWrapDp(addCap, 124, 460, 76)

    // 10. Dual Peanut Blob (Apps + AI — leveled cleanly with unified bold rounded icons)
    val dualBlob = SpaceBlobView(this, SpaceShapes.DUAL_PEANUT, 164f, 82f, Color.WHITE).apply {
        rotation = -1.5f
    }
    placeDp(dualBlob, 212, 314, 164, 82)

    val appsWrap = FrameLayout(this).apply {
        clipChildren = false
        clipToPadding = false
        isClickable = true
        isFocusable = true
        contentDescription = "Приложения"
        setOnClickListener { openSheet("apps") }
        makeDpadFocusable(this, darkSurface = true)
    }
    val appsVisual = makeVisualLayer(appsWrap)
    appsVisual.addView(
        SpaceBlobView(this, SpaceShapes.APPS, 54f, 54f, Color.parseColor("#7B7B7B"), hasShadow = false),
        FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT)
    )
    appsVisual.addView(ImageView(this).apply {
        setImageResource(R.drawable.ic_apps_round)
    }, FrameLayout.LayoutParams(dp(24), dp(24), Gravity.CENTER))
    attachPressFeedback(appsWrap, appsVisual)
    placeDp(appsWrap, 229, 326, 56, 56)
    val appsCap = TextView(this).apply {
        text = "Приложения"
        textSize = 9.4f
        typeface = Typeface.DEFAULT_BOLD
        setTextColor(ZColors.LABEL_ON_SPACE)
        gravity = Gravity.CENTER
    }
    placeWrapDp(appsCap, 213, 400, 88)

    val aiWrap = FrameLayout(this).apply {
        clipChildren = false
        clipToPadding = false
        isClickable = true
        isFocusable = true
        contentDescription = "ИИ-агент"
        setOnClickListener { openSheet("ai", "helper") }
        makeDpadFocusable(this, darkSurface = true)
    }
    val aiVisual = makeVisualLayer(aiWrap)
    aiVisual.addView(
        SpaceBlobView(this, SpaceShapes.AI, 54f, 54f, Color.parseColor("#7B7B7B"), hasShadow = false),
        FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT)
    )
    aiVisual.addView(ImageView(this).apply {
        setImageResource(R.drawable.ic_ai_chip)
    }, FrameLayout.LayoutParams(dp(28), dp(28), Gravity.CENTER))
    attachPressFeedback(aiWrap, aiVisual)
    placeDp(aiWrap, 303, 326, 56, 56)
    val aiCap = TextView(this).apply {
        text = "ИИ-агент"
        textSize = 9.4f
        typeface = Typeface.DEFAULT_BOLD
        setTextColor(ZColors.LABEL_ON_SPACE)
        gravity = Gravity.CENTER
    }
    placeWrapDp(aiCap, 294, 400, 74)

    stoneFloaters += MainActivity.StoneFloater(ampDp = 3.6f, periodSec = 5.8f, phaseRad = 3.7f) { dy ->
        dualBlob.translationY = dy
        appsVisual.translationY = dy
        aiVisual.translationY = dy
    }

    // Uniformly scale the 390x844dp scene like CSS transform:scale(min(vw/390, vh/844))
    // so icons, pills, captions, and HUD never clip or leave the white planet disc on any aspect ratio.
    var lastW = 0
    var lastH = 0
    root.addOnLayoutChangeListener { _, left, top, right, bottom, _, _, _, _ ->
        val w = right - left - root.paddingLeft - root.paddingRight
        val h = bottom - top - root.paddingTop - root.paddingBottom
        if (w <= 0 || h <= 0 || (w == lastW && h == lastH)) return@addOnLayoutChangeListener
        lastW = w
        lastH = h
        val s = min(w.toFloat() / refW.toFloat(), h.toFloat() / refH.toFloat())
        scene.pivotX = refW * 0.5f
        scene.pivotY = refH * 0.5f
        scene.scaleX = s
        scene.scaleY = s
        // Anchor scene bottom to viewport bottom so HUD always aligns neatly on top of the planet horizon
        val scaledH = refH * s
        scene.translationY = (h - scaledH) * 0.5f

        val planetH = (282f * resources.displayMetrics.density * s).toInt().coerceAtLeast(1)
        val pLp = planetBox.layoutParams as FrameLayout.LayoutParams
        pLp.width = w
        pLp.height = planetH
        pLp.gravity = Gravity.BOTTOM
        planetBox.layoutParams = pLp
    }

    root.addView(scene, FrameLayout.LayoutParams(refW, refH, Gravity.CENTER))
    return root
}

/** Builds the monochrome white Profiles & WARP (Easy) sheet content. */
internal fun MainActivity.buildProfilesSheet(): ScrollView {
    val scroll = ScrollView(this)
    val col = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        setPadding(dp(18), dp(12), dp(18), dp(26))
    }
    scroll.addView(col)

    // Mode switcher: VPS (zguard://) | WARP (Easy) with sliding thumb
    val modeRow = FrameLayout(this).apply {
        background = boxBg(ZColors.SURFACE, ZColors.BORDER, 1, 999)
        setPadding(dp(4), dp(4), dp(4), dp(4))
    }
    profModeThumb = View(this).apply {
        background = boxBg(ZColors.T1, Color.TRANSPARENT, 0, 999)
        elevation = 0f
    }
    val modeBtnsRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
    profModeVpsBtn = TextView(this).apply {
        text = "VPS (zguard://)"
        textSize = sp(11.5f)
        typeface = Typeface.DEFAULT_BOLD
        gravity = Gravity.CENTER
        setPadding(dp(10), dp(8), dp(10), dp(8))
        isClickable = true
        setOnClickListener {
            if (prefs.warpMode) {
                prefs.warpMode = false
                refreshWarpUi(animate = true)
                renderState()
            }
        }
        makeDpadFocusable(this)
    }
    profModeWarpBtn = TextView(this).apply {
        text = "WARP (Easy)"
        textSize = sp(11.5f)
        typeface = Typeface.DEFAULT_BOLD
        gravity = Gravity.CENTER
        setPadding(dp(10), dp(8), dp(10), dp(8))
        isClickable = true
        setOnClickListener {
            if (!prefs.warpMode) {
                prefs.warpMode = true
                refreshWarpUi(animate = true)
                renderState()
            }
        }
        makeDpadFocusable(this)
    }
    modeBtnsRow.addView(profModeVpsBtn, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
    modeBtnsRow.addView(profModeWarpBtn, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
    modeRow.addView(profModeThumb, FrameLayout.LayoutParams(0, ViewGroup.LayoutParams.MATCH_PARENT))
    modeRow.addView(modeBtnsRow, FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
    modeBtnsRow.bringToFront()
    modeRow.addOnLayoutChangeListener { _, _, _, _, _, _, _, _, _ ->
        val activeBtn = if (prefs.warpMode) profModeWarpBtn else profModeVpsBtn
        if (activeBtn.width > 0 && activeBtn.height > 0) {
            val lp = profModeThumb.layoutParams
            if (lp.width != activeBtn.width || lp.height != activeBtn.height) {
                lp.width = activeBtn.width
                lp.height = activeBtn.height
                profModeThumb.layoutParams = lp
            }
            profModeThumb.translationX = activeBtn.left.toFloat()
        }
    }
    linkHorizontalFocus(profModeVpsBtn, profModeWarpBtn)
    col.addView(modeRow, lpMatch(0, 12))

    // --- VPS Section ---
    profVpsSection = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
    val headRow = LinearLayout(this).apply {
        orientation = LinearLayout.HORIZONTAL
        gravity = Gravity.CENTER_VERTICAL
    }
    profilesHeaderLabel = sectionTitle("ПРОФИЛИ (0)").apply {
        layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
    }
    val maskBtn = smallPill(if (prefs.hideProfileDetails) "Показать" else "Скрыть", false) {
        prefs.hideProfileDetails = !prefs.hideProfileDetails
        profilesMaskBtn.text = if (prefs.hideProfileDetails) "Показать" else "Скрыть"
        refreshProfilesUi()
        renderState()
    }
    profilesMaskBtn = maskBtn
    headRow.addView(profilesHeaderLabel)
    headRow.addView(maskBtn)
    profVpsSection.addView(headRow, lpMatch(0, 8))

    profilesListContainer = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
    profVpsSection.addView(profilesListContainer)

    profVpsSection.addView(dividerView(), lpMatch(10, 10))
    profVpsSection.addView(sectionTitle("ИМПОРТ ZGUARD://"), lpMatch(0, 6))

    val uriInput = darkInput("zguard://...", 3, true)
    profVpsSection.addView(uriInput, lpMatch(0, 8))

    val btnRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
    val pasteBtn = actionButton("Из буфера", false) { pasteFromClipboard(uriInput) }
    val saveBtn = actionButton("Сохранить профиль", true) { saveProfileFromInput(uriInput) }
    btnRow.addView(pasteBtn, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 0.9f).apply { rightMargin = dp(5) })
    btnRow.addView(saveBtn, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1.3f).apply { leftMargin = dp(5) })
    linkHorizontalFocus(pasteBtn, saveBtn)
    profVpsSection.addView(btnRow)
    col.addView(profVpsSection)

    // --- Cloudflare WARP (Easy) Section ---
    profWarpSection = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }

    // Probe buttons row
    val probeRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
    warpScanBtn = smallPill("Проверка WARP", false) { runWarpScanUi() }
    warpTraceBtn = smallPill("Выход", false) { runWarpTraceUi() }
    warpSpeedBtn = smallPill("Скорость", false) { runWarpSpeedUi() }
    probeRow.addView(warpScanBtn, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1.2f).apply { rightMargin = dp(4) })
    probeRow.addView(warpTraceBtn, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 0.9f).apply { leftMargin = dp(2); rightMargin = dp(2) })
    probeRow.addView(warpSpeedBtn, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 0.9f).apply { leftMargin = dp(4) })
    profWarpSection.addView(probeRow, lpMatch(0, 6))

    warpProbeOutput = TextView(this).apply {
        text = ""
        textSize = sp(10.8f)
        typeface = Typeface.MONOSPACE
        setTextColor(ZColors.T2)
        visibility = View.GONE
    }
    profWarpSection.addView(warpProbeOutput, lpMatch(2, 6))

    warpScanResultsBox = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
    profWarpSection.addView(warpScanResultsBox, lpMatch(0, 8))

    // Endpoint override card
    val epCard = cardLayout()
    epCard.addView(sectionTitle("ENDPOINT (ОПЦ.)"), lpMatch(0, 5))
    warpEndpointInput = darkInput("Авто (engage / рабочий IP)", 1, true).apply {
        setText(prefs.warpEndpointOverride)
    }
    epCard.addView(warpEndpointInput, lpMatch(0, 6))
    val epPresets = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
    listOf(
        "" to "Авто",
        "162.159.192.1:2408" to "192.1",
        "162.159.193.1:500" to "193.1:500",
        "188.114.96.1:2408" to "188.114"
    ).forEachIndexed { idx, (epVal, epLabel) ->
        val p = smallPill(epLabel, false) {
            warpEndpointInput.setText(epVal)
            prefs.warpEndpointOverride = epVal
            toast(if (epVal.isEmpty()) "Endpoint: Авто" else "Endpoint: $epVal")
            if (TunnelState.activeMode == "warp" && TunnelState.state == "connected") {
                applyRestartIfRunning("WARP endpoint обновлён")
            }
        }
        epPresets.addView(p, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
            if (idx > 0) leftMargin = dp(4)
        })
    }
    epCard.addView(epPresets)
    profWarpSection.addView(epCard, lpMatch(0, 8))

    // Smart DNS + MTU + Reserved card
    val optCard = cardLayout()
    warpSmartDnsCheck = CheckBox(this).apply {
        text = "Smart DNS в режиме WARP (для Gemini / AI)"
        textSize = sp(11.8f)
        typeface = Typeface.DEFAULT_BOLD
        setTextColor(ZColors.T1)
        buttonTintList = ColorStateList.valueOf(ZColors.T1)
        isChecked = prefs.warpSmartDnsEnabled
        setOnCheckedChangeListener { _, checked ->
            prefs.warpSmartDnsEnabled = checked
            if (TunnelState.activeMode == "warp" && TunnelState.state == "connected") {
                applyRestartIfRunning(if (checked) "Smart DNS включён" else "Smart DNS выключен")
            }
        }
        makeDpadFocusable(this)
    }
    optCard.addView(warpSmartDnsCheck)
    warpSmartDnsInput = darkInput("dns.comss.one", 1, true).apply {
        setText(prefs.warpSmartDns)
    }
    optCard.addView(warpSmartDnsInput, lpMatch(4, 6))
    val sdRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
    listOf("dns.comss.one" to "comss.one", "dns.malw.link" to "malw.link").forEachIndexed { idx, (v, l) ->
        val p = smallPill(l, false) {
            warpSmartDnsInput.setText(v)
            prefs.warpSmartDns = v
            toast("Smart DNS: $v")
            if (TunnelState.activeMode == "warp" && TunnelState.state == "connected") {
                applyRestartIfRunning("Smart DNS: $v")
            }
        }
        sdRow.addView(p, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
            if (idx > 0) leftMargin = dp(5)
        })
    }
    optCard.addView(sdRow, lpMatch(0, 8))

    optCard.addView(sectionTitle("MTU"), lpMatch(0, 4))
    warpMtuButtons.clear()
    val mtuRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
    listOf(1280, 1360, 1420).forEachIndexed { idx, m ->
        val b = smallPill(m.toString(), prefs.warpMtu == m) {
            prefs.warpMtu = m
            refreshWarpUi(animate = false)
            if (TunnelState.activeMode == "warp" && TunnelState.state == "connected") {
                applyRestartIfRunning("MTU: $m")
            }
        }
        warpMtuButtons += m to b
        mtuRow.addView(b, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
            if (idx > 0) leftMargin = dp(5)
        })
    }
    optCard.addView(mtuRow, lpMatch(0, 8))

    optCard.addView(sectionTitle("АНТИ-DPI (WARP)"), lpMatch(0, 4))
    warpNoiseButtons.clear()
    val noiseRows = listOf(
        listOf("auto" to "Авто", "quic" to "QUIC", "dns" to "DNS"),
        listOf("stun" to "STUN", "junk" to "Junk", "off" to "Выкл")
    )
    noiseRows.forEachIndexed { rowIdx, items ->
        val row = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        items.forEachIndexed { idx, (key, label) ->
            val b = smallPill(label, prefs.warpNoiseMode == key) {
                prefs.warpNoiseMode = key
                refreshWarpUi(animate = false)
                if (TunnelState.activeMode == "warp" && TunnelState.state == "connected") {
                    applyRestartIfRunning("Анти-DPI: $label")
                }
            }
            warpNoiseButtons += key to b
            row.addView(b, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
                if (idx > 0) leftMargin = dp(5)
            })
        }
        optCard.addView(row, lpMatch(0, if (rowIdx == 0) 4 else 6))
    }

    warpReservedCheck = CheckBox(this).apply {
        text = "Передавать reserved (client_id)"
        textSize = sp(11.5f)
        setTextColor(ZColors.T1)
        buttonTintList = ColorStateList.valueOf(ZColors.T1)
        isChecked = prefs.warpUseReserved
        setOnCheckedChangeListener { _, checked ->
            prefs.warpUseReserved = checked
            if (TunnelState.activeMode == "warp" && TunnelState.state == "connected") {
                applyRestartIfRunning("WARP reserved обновлено")
            }
        }
        makeDpadFocusable(this)
    }
    optCard.addView(warpReservedCheck)
    optCard.addView(actionButton("Сохранить настройки WARP", false) {
        prefs.warpEndpointOverride = warpEndpointInput.text.toString().trim()
        prefs.warpSmartDns = warpSmartDnsInput.text.toString().trim().ifBlank { "dns.comss.one" }
        prefs.warpSmartDnsEnabled = warpSmartDnsCheck.isChecked
        prefs.warpUseReserved = warpReservedCheck.isChecked
        if (TunnelState.activeMode == "warp" && TunnelState.state == "connected") {
            applyRestartIfRunning("Настройки WARP сохранены")
        } else {
            toast("Настройки WARP сохранены")
        }
    }, lpMatch(6, 0))
    profWarpSection.addView(optCard, lpMatch(0, 8))

    // Regenerate / delete profile row
    val mgmtRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
    val regenBtn = actionButton("Пересоздать WARP", false) { regenerateWarpProfile() }
    val delWarpBtn = actionButton("Удалить", false) {
        prefs.warpProfileJson = ""
        warpScanResultsBox.removeAllViews()
        warpProbeOutput.visibility = View.GONE
        if (TunnelState.activeMode == "warp" && (TunnelState.state == "connected" || TunnelState.state == "connecting")) {
            onConnectToggle()
        }
        refreshWarpUi(animate = false)
        renderState()
        toast("WARP профиль удалён")
    }
    mgmtRow.addView(regenBtn, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1.3f).apply { rightMargin = dp(4) })
    mgmtRow.addView(delWarpBtn, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 0.9f).apply { leftMargin = dp(4) })
    profWarpSection.addView(mgmtRow, lpMatch(0, 10))

    // Optional manual JSON import (for PC -> phone transfer if mobile registration is blocked)
    profWarpSection.addView(dividerView(), lpMatch(4, 8))
    profWarpSection.addView(sectionTitle("ИМПОРТ WARP JSON (ОПЦ.)"), lpMatch(0, 5))
    warpImportInput = darkInput("Вставьте JSON профиля WARP с ПК", 2, true)
    profWarpSection.addView(warpImportInput, lpMatch(0, 6))
    val impRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
    val impPaste = actionButton("Из буфера", false) { pasteFromClipboard(warpImportInput) }
    val impSave = actionButton("Сохранить JSON", false) { importWarpJsonFromInput() }
    impRow.addView(impPaste, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 0.9f).apply { rightMargin = dp(4) })
    impRow.addView(impSave, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1.1f).apply { leftMargin = dp(4) })
    profWarpSection.addView(impRow)

    col.addView(profWarpSection)
    refreshWarpUi(animate = false)
    return scroll
}

internal fun MainActivity.refreshWarpUi(animate: Boolean = false) {
    if (!isWarpUiReady()) return
    val isWarp = prefs.warpMode
    profModeVpsBtn.setTextColor(if (!isWarp) Color.WHITE else ZColors.T1)
    profModeWarpBtn.setTextColor(if (isWarp) Color.WHITE else ZColors.T1)

    val activeBtn = if (isWarp) profModeWarpBtn else profModeVpsBtn
    if (activeBtn.width > 0 && activeBtn.height > 0) {
        val lp = profModeThumb.layoutParams
        if (lp.width != activeBtn.width || lp.height != activeBtn.height) {
            lp.width = activeBtn.width
            lp.height = activeBtn.height
            profModeThumb.layoutParams = lp
        }
        profModeThumb.animate().cancel()
        if (animate) {
            profModeThumb.animate()
                .translationX(activeBtn.left.toFloat())
                .setDuration(240)
                .setInterpolator(android.view.animation.PathInterpolator(0.22f, 1f, 0.36f, 1f))
                .start()
        } else {
            profModeThumb.translationX = activeBtn.left.toFloat()
        }
    } else {
        activeBtn.post { refreshWarpUi(animate = false) }
    }

    val prevMode = profLastModeWarp
    profLastModeWarp = isWarp
    val targetSection = if (isWarp) "warp" else "vps"
    if (prevMode != null && prevMode != isWarp) {
        switchSubTabAnimated(
            mapOf("vps" to profVpsSection, "warp" to profWarpSection),
            listOf("vps", "warp"),
            targetSection,
            animate = animate
        )
    } else {
        profVpsSection.visibility = if (isWarp) View.GONE else View.VISIBLE
        profWarpSection.visibility = if (isWarp) View.VISIBLE else View.GONE
        profVpsSection.alpha = 1f
        profVpsSection.translationX = 0f
        profWarpSection.alpha = 1f
        profWarpSection.translationX = 0f
    }

    warpMtuButtons.forEach { (m, btn) ->
        val on = prefs.warpMtu == m
        btn.setTextColor(if (on) Color.WHITE else Color.parseColor("#333333"))
        btn.background = boxBg(if (on) ZColors.T1 else Color.WHITE, if (on) ZColors.T1 else ZColors.BORDER_STRONG, 1, 999)
    }
    warpNoiseButtons.forEach { (mode, btn) ->
        val on = prefs.warpNoiseMode == mode
        btn.setTextColor(if (on) Color.WHITE else Color.parseColor("#333333"))
        btn.background = boxBg(if (on) ZColors.T1 else Color.WHITE, if (on) ZColors.T1 else ZColors.BORDER_STRONG, 1, 999)
    }
}

private fun MainActivity.regenerateWarpProfile() {
    if (warpBusy) return
    warpBusy = true
    warpProbeOutput.visibility = View.VISIBLE
    warpProbeOutput.text = "Регистрация нового Cloudflare WARP профиля…"
    runNetBg {
        val res = try { JSONObject(ZGuardNative.warpRegister().orEmpty()) } catch (_: Exception) { null }
        runOnUiThread {
            warpBusy = false
            if (!isUiAlive()) return@runOnUiThread
            if (res != null && res.optBoolean("ok", false)) {
                prefs.warpProfileJson = res.getJSONObject("profile").toString()
                warpProbeOutput.text = ""
                warpProbeOutput.visibility = View.GONE
                refreshWarpUi(animate = false)
                renderState()
                if (TunnelState.activeMode == "warp" && TunnelState.state == "connected") {
                    applyRestartIfRunning("WARP профиль обновлён")
                } else {
                    toast("WARP профиль создан")
                }
            } else {
                val err = res?.optString("error", "Ошибка регистрации WARP") ?: "Ошибка регистрации WARP"
                warpProbeOutput.text = "Ошибка: $err"
                toast(err)
            }
        }
    }
}

private fun MainActivity.runWarpScanUi() {
    if (warpBusy) return
    warpBusy = true
    warpProbeOutput.visibility = View.VISIBLE
    warpProbeOutput.text = "Подбор Cloudflare WARP endpoint и маскировки…"
    warpScanResultsBox.removeAllViews()
    val scanNoiseMode = prefs.warpNoiseMode
    runNetBg {
        var profRaw = prefs.warpProfileJson
        if (profRaw.isBlank()) {
            val reg = try { JSONObject(ZGuardNative.warpRegister().orEmpty()) } catch (_: Exception) { null }
            if (reg == null || !reg.optBoolean("ok", false)) {
                val err = reg?.optString("error", "Не удалось зарегистрировать WARP") ?: "Не удалось зарегистрировать WARP"
                runOnUiThread {
                    warpBusy = false
                    if (!isUiAlive()) return@runOnUiThread
                    warpProbeOutput.text = "Ошибка: $err"
                    toast(err)
                }
                return@runNetBg
            }
            profRaw = reg.getJSONObject("profile").toString()
            prefs.warpProfileJson = profRaw
        }
        val res = try {
            JSONObject(
                ZGuardNative.warpScan(
                    ZGuardVpnService.currentInstance(),
                    profRaw,
                    prefs.warpUseReserved,
                    scanNoiseMode
                ).orEmpty()
            )
        } catch (_: Exception) {
            null
        }
        runOnUiThread {
            warpBusy = false
            if (!isUiAlive()) return@runOnUiThread
            refreshWarpUi()
            if (res == null || !res.optBoolean("ok", false)) {
                val err = res?.optString("error", "Ошибка проверки WARP") ?: "Ошибка проверки WARP"
                warpProbeOutput.text = "Ошибка: $err"
                toast(err)
                return@runOnUiThread
            }
            val arr = res.optJSONArray("results")
            if (arr == null || arr.length() == 0) {
                warpProbeOutput.text = "Рабочих endpoints не найдено — попробуйте другой режим Анти-DPI, сеть или reserved."
                return@runOnUiThread
            }
            val bestNoise = res.optString("best_noise", "").trim().lowercase()
            if (bestNoise.isNotEmpty() && bestNoise != "auto") {
                prefs.warpLastWorkingNoise = bestNoise
            }
            val savedEps = mutableListOf<String>()
            for (i in 0 until arr.length()) {
                val ep = arr.getJSONObject(i).optString("endpoint").trim()
                if (ep.isNotEmpty()) savedEps += ep
            }
            if (savedEps.isNotEmpty()) {
                prefs.warpSavedEndpoints = savedEps.distinct().take(12).joinToString("\n")
            }
            val best = arr.getJSONObject(0)
            val bestEp = best.optString("endpoint")
            val bestRtt = best.optLong("rtt_ms")
            val noiseSuffix = if (bestNoise.isNotEmpty() && bestNoise != "auto") " · ${bestNoise.uppercase()}" else ""
            prefs.warpEndpointOverride = bestEp
            warpEndpointInput.setText(bestEp)
            warpProbeOutput.text = "Лучший: $bestEp (${bestRtt} мс)$noiseSuffix — выбран автоматически."
            for (i in 0 until arr.length()) {
                val item = arr.getJSONObject(i)
                val ep = item.optString("endpoint")
                val rtt = item.optLong("rtt_ms")
                val okCnt = item.optInt("ok_count")
                val tot = item.optInt("total_probes")
                val row = LinearLayout(this).apply {
                    orientation = LinearLayout.HORIZONTAL
                    gravity = Gravity.CENTER_VERTICAL
                    background = boxBg(if (i == 0) Color.WHITE else ZColors.SURFACE, if (i == 0) ZColors.T1 else ZColors.BORDER, 1, 10)
                    setPadding(dp(10), dp(7), dp(10), dp(7))
                    isClickable = true
                    setOnClickListener {
                        prefs.warpEndpointOverride = ep
                        warpEndpointInput.setText(ep)
                        if (TunnelState.activeMode == "warp" && TunnelState.state == "connected") {
                            applyRestartIfRunning("WARP endpoint: $ep")
                        } else {
                            toast("Выбран $ep")
                        }
                        refreshWarpUi()
                    }
                    makeDpadFocusable(this)
                }
                row.addView(TextView(this).apply {
                    text = ep
                    textSize = sp(11f)
                    typeface = Typeface.MONOSPACE
                    setTextColor(ZColors.T1)
                    layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
                })
                row.addView(TextView(this).apply {
                    text = "$okCnt/$tot · ${rtt} мс"
                    textSize = sp(10.5f)
                    typeface = Typeface.DEFAULT_BOLD
                    setTextColor(ZColors.T2)
                })
                warpScanResultsBox.addView(row, lpMatch(0, 4))
            }
            if (TunnelState.activeMode == "warp" && TunnelState.state == "connected") {
                applyRestartIfRunning("Лучший WARP: $bestEp")
            }
        }
    }
}

private fun MainActivity.runWarpTraceUi() {
    if (warpBusy) return
    warpBusy = true
    warpProbeOutput.visibility = View.VISIBLE
    warpProbeOutput.text = "Запрос cdn-cgi/trace…"
    runNetBg {
        val res = try { JSONObject(ZGuardNative.warpTrace().orEmpty()) } catch (_: Exception) { null }
        runOnUiThread {
            warpBusy = false
            if (!isUiAlive()) return@runOnUiThread
            if (res != null && res.optBoolean("ok", false)) {
                val ip = res.optString("ip")
                val loc = res.optString("loc")
                val colo = res.optString("colo")
                val ws = res.optString("warp_status")
                val rtt = res.optLong("rtt_ms")
                warpProbeOutput.text = "IP: $ip • $loc / $colo • warp=$ws • ${rtt} мс"
            } else {
                warpProbeOutput.text = "Ошибка trace: ${res?.optString("error", "недоступно") ?: "недоступно"}"
            }
        }
    }
}

private fun MainActivity.runWarpSpeedUi() {
    if (warpBusy) return
    warpBusy = true
    warpProbeOutput.visibility = View.VISIBLE
    warpProbeOutput.text = "Тест скорости Cloudflare (5 МБ)…"
    runNetBg {
        val res = try { JSONObject(ZGuardNative.warpSpeed().orEmpty()) } catch (_: Exception) { null }
        runOnUiThread {
            warpBusy = false
            if (!isUiAlive()) return@runOnUiThread
            if (res != null && res.optBoolean("ok", false)) {
                val mbps = String.format(java.util.Locale.US, "%.1f", res.optDouble("mbps", 0.0))
                val ttfb = res.optLong("ttfb_ms")
                warpProbeOutput.text = "Скорость загрузки: $mbps Мбит/с (${ttfb} мс)"
            } else {
                warpProbeOutput.text = "Ошибка теста скорости: ${res?.optString("error", "недоступно") ?: "недоступно"}"
            }
        }
    }
}

private fun MainActivity.importWarpJsonFromInput() {
    val raw = warpImportInput.text.toString().trim()
    if (raw.isEmpty()) {
        toast("Вставьте JSON профиля WARP")
        return
    }
    val res = try { JSONObject(ZGuardNative.validateWarpProfile(raw).orEmpty()) } catch (_: Exception) { null }
    if (res == null || !res.optBoolean("ok", false)) {
        toast(res?.optString("error", "Некорректный JSON WARP") ?: "Некорректный JSON WARP")
        return
    }
    prefs.warpProfileJson = res.getJSONObject("profile").toString()
    warpImportInput.setText("")
    refreshWarpUi()
    renderState()
    toast("WARP профиль импортирован")
}

internal fun MainActivity.refreshProfilesUi() {
    if (!isProfilesUiReady()) return
    val list = prefs.getSavedProfiles()
    val active = prefs.activeLink
    val hide = prefs.hideProfileDetails
    if (isProfilesHeaderReady()) {
        profilesHeaderLabel.text = "ПРОФИЛИ (${list.size})"
    }
    if (isProfilesMaskReady()) {
        profilesMaskBtn.text = if (hide) "Показать" else "Скрыть"
    }
    profilesListContainer.removeAllViews()
    if (list.isEmpty()) {
        profilesListContainer.addView(TextView(this).apply {
            text = "Пока нет сохранённых профилей. Вставьте ссылку zguard:// ниже."
            textSize = sp(11.5f)
            setTextColor(ZColors.T2)
            setPadding(dp(2), dp(6), dp(2), dp(8))
        })
        return
    }
    list.forEach { p ->
        val isActive = p.link == active
        val row = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            background = boxBg(
                if (isActive) Color.WHITE else ZColors.SURFACE,
                if (isActive) ZColors.T1 else ZColors.BORDER,
                if (isActive) 2 else 1,
                15
            )
            setPadding(dp(12), dp(10), dp(10), dp(10))
            isClickable = true
            setOnClickListener {
                if (!isActive) {
                    prefs.activeLink = p.link
                    cachedProfileLink = ""
                    cachedProfileJson = null
                    refreshProfilesUi()
                    applyRestartIfRunning("Выбран профиль «${p.name}»")
                }
            }
            makeDpadFocusable(this)
            attachPressFeedback(this)
        }
        val info = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
        }
        val titleRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        if (isActive) {
            titleRow.addView(TextView(this).apply {
                text = "АКТИВЕН"
                textSize = 8.5f
                typeface = Typeface.DEFAULT_BOLD
                setTextColor(Color.WHITE)
                background = boxBg(ZColors.T1, Color.TRANSPARENT, 0, 999)
                setPadding(dp(6), dp(2), dp(6), dp(2))
            }, LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { rightMargin = dp(6) })
        }
        titleRow.addView(TextView(this).apply {
            text = if (hide) "Профиль скрыт" else p.name
            textSize = sp(12.8f)
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(ZColors.T1)
            maxLines = 1
            ellipsize = TextUtils.TruncateAt.END
        })
        info.addView(titleRow)
        info.addView(TextView(this).apply {
            text = if (hide) "•••.•••.•••.•••:•••••" else "${p.endpoint}:${p.port}"
            textSize = sp(10.5f)
            typeface = Typeface.MONOSPACE
            setTextColor(ZColors.T2)
            maxLines = 1
            ellipsize = TextUtils.TruncateAt.END
        }, lpMatch(2, 1))
        info.addView(TextView(this).apply {
            text = if (p.transport == "udp_wgobfs") "UDP wgobfs" else "ICMP CGNAT"
            textSize = sp(10.5f)
            setTextColor(ZColors.T3)
        })
        row.addView(info)

        val delBtn = TextView(this).apply {
            text = "×"
            textSize = 18f
            typeface = Typeface.DEFAULT_BOLD
            gravity = Gravity.CENTER
            setTextColor(ZColors.T1)
            background = boxBg(Color.WHITE, ZColors.BORDER_STRONG, 1, 10)
            isClickable = true
            setOnClickListener {
                val wasActive = p.link == prefs.activeLink
                prefs.removeProfile(p.link)
                cachedProfileLink = ""
                cachedProfileJson = null
                refreshProfilesUi()
                if (wasActive && (TunnelState.state == "connected" || TunnelState.state == "connecting")) {
                    if (prefs.activeLink.isNotBlank()) {
                        applyRestartIfRunning("Профиль удалён")
                    } else {
                        onConnectToggle()
                        toast("Профиль удалён")
                    }
                } else {
                    renderState()
                    toast("Профиль удалён")
                }
            }
            makeDpadFocusable(this)
        }
        row.addView(delBtn, LinearLayout.LayoutParams(dp(32), dp(32)).apply { leftMargin = dp(8) })
        profilesListContainer.addView(row, lpMatch(0, 7))
    }
}

internal fun MainActivity.renderState() {
    val active = prefs.activeLink
    val dec = if (active.isNotBlank()) {
        if (cachedProfileLink == active && cachedProfileJson != null) {
            cachedProfileJson
        } else {
            val parsed = try { JSONObject(ZGuardNative.decodeProfile(active).orEmpty()) } catch (_: Exception) { null }
            cachedProfileLink = active
            cachedProfileJson = parsed
            parsed
        }
    } else {
        cachedProfileLink = ""
        cachedProfileJson = null
        null
    }

    val okProf = dec != null && dec.optBoolean("ok", false)
    val hide = prefs.hideProfileDetails
    val state = TunnelState.state
    val motion = prefs.spaceMotionEnabled

    // Sync animated views
    spaceBackdrop.setTunnelState(state)
    spaceBackdrop.setMotionEnabled(motion)
    spacePlanet.setTunnelState(state)
    spacePlanet.setMotionEnabled(motion)
    spacePowerBlob.setPowerState(state)
    spacePowerBlob.setMotionEnabled(motion)

    // Top profile pill
    val isWarpMode = prefs.warpMode
    spacePillText.text = when {
        isWarpMode && hide -> "Z-Guard Easy · WARP"
        isWarpMode -> prefs.warpEndpointOverride.ifBlank { "WARP · Cloudflare" }
        !okProf -> "Нет профиля"
        hide -> "Z-Guard · скрыт"
        else -> dec.optString("name", "Z-Guard")
    }
    spaceProtoSwitch.setVisualAlpha(if (isWarpMode) 0.45f else 1f)
    spaceEyeBtn.setImageResource(if (hide) R.drawable.ic_eye_off else R.drawable.ic_eye)
    spacePillDot.background = GradientDrawable().apply {
        shape = GradientDrawable.OVAL
        when (state) {
            "connected" -> {
                setColor(Color.WHITE)
            }
            "connecting" -> {
                setColor(Color.parseColor("#AAAAAA"))
                setStroke((1.5f * resources.displayMetrics.density).toInt(), Color.WHITE)
            }
            else -> {
                setColor(Color.TRANSPARENT)
                setStroke((1.5f * resources.displayMetrics.density).toInt(), Color.WHITE)
            }
        }
    }

    // Power button color + halo
    spacePowerBlob.setFillColor(
        when (state) {
            "connected" -> Color.parseColor("#0F0F0F")
            "connecting" -> Color.parseColor("#3F3F3F")
            else -> Color.parseColor("#7B7B7B")
        }
    )

    // Segmented switches
    spaceProtoSwitch.setSelected(if (isWarpMode) "" else prefs.transportOverride, animate = true)
    spaceModeSwitch.setSelected(prefs.routingMode, animate = true)

    // Real autohostlist badge (hidden when 0 — fixes mockup hardcoded "6")
    val autoCnt = TunnelState.autoDomains
    if (autoCnt > 0) {
        spaceAutoBadge.text = if (autoCnt > 99) "99+" else autoCnt.toString()
        spaceAutoBadge.visibility = View.VISIBLE
    } else {
        spaceAutoBadge.visibility = View.GONE
    }

    // Planet HUD
    spaceHudStateText.text = when (state) {
        "connected" -> "ЗАЩИЩЕНО"
        "connecting" -> "ПОДКЛЮЧЕНИЕ…"
        "error" -> TunnelState.error.ifBlank { "ОШИБКА" }.take(40).uppercase()
        else -> "ОТКЛЮЧЕНО"
    }
    spaceHudDot.background = GradientDrawable().apply {
        shape = GradientDrawable.OVAL
        when (state) {
            "connected" -> setColor(Color.parseColor("#0F0F0F"))
            "connecting" -> {
                setColor(Color.parseColor("#7B7B7B"))
                setStroke((1.5f * resources.displayMetrics.density).toInt(), Color.parseColor("#0F0F0F"))
            }
            "error" -> setColor(ZColors.ERR)
            else -> {
                setColor(Color.TRANSPARENT)
                setStroke((1.5f * resources.displayMetrics.density).toInt(), Color.parseColor("#0F0F0F"))
            }
        }
    }

    val uptimeSec = if (state == "connected" && TunnelState.connectedSinceMs > 0L) {
        ((SystemClock.elapsedRealtime() - TunnelState.connectedSinceMs) / 1000L).coerceAtLeast(0L)
    } else 0L
    spaceTimerText.text = fmtDuration(uptimeSec)
    spaceTimerText.setTextColor(Color.parseColor(if (state == "connected") "#0F0F0F" else "#6F6F6F"))

    val trShort = when {
        isWarpMode -> {
            val n = TunnelState.activeNoise.trim()
            if (state == "connected" && n.isNotEmpty() && n != "off") "WARP/${n.uppercase()}" else "WARP"
        }
        prefs.transportOverride == "icmp_cgnat" -> "ICMP"
        prefs.transportOverride == "udp_wgobfs" -> "UDP"
        else -> "АВТО"
    }
    val modeShort = if (prefs.routingMode == "full") "ВЕСЬ" else "УМНАЯ"
    val pingTxt = if (TunnelState.pingMs >= 0) "${TunnelState.pingMs} ms" else "—"
    val epTxt = when {
        isWarpMode -> {
            if (hide) "WARP"
            else TunnelState.endpointInfo.ifBlank { prefs.warpEndpointOverride.ifBlank { "Cloudflare" } }
        }
        hide || !okProf -> "Скрыт"
        else -> "${dec.optString("endpoint")}:${dec.optInt("port")}"
    }
    spaceNodeLine.text = "$epTxt · $trShort / $modeShort · $pingTxt"

    spaceStatDown.text = fmtSpeedMbps(TunnelState.rxSpeedBps)
    spaceStatUp.text = fmtSpeedMbps(TunnelState.txSpeedBps)
    spaceStatTotal.text = fmtBytes(TunnelState.rxBytes + TunnelState.txBytes)

    // Update live panel sheet status if open
    updatePanelSheetStatus()

    // Logs update (shared with LogsTab)
    if (state == "connecting" && lastTunnelStateForLogs != "connecting") {
        clearedLogsSnapshot = ""
        clearedLogsTail = emptyList()
    }
    lastTunnelStateForLogs = state
    if (isLogsViewsReady()) {
        val rtLabel = if (prefs.routingMode == "full") "Весь трафик" else "Умная"
        diagBar.text = "Режим: $rtLabel | Fake-IP: ${TunnelState.fakeIpCount} | VPN: ${TunnelState.vpnDomains} / Direct: ${TunnelState.directDomains} | Обучено: $autoCnt"
        val rawLogs = TunnelState.logs
        val nextLogs = if (clearedLogsSnapshot.isNotEmpty()) {
            when {
                rawLogs == clearedLogsSnapshot -> "Ожидание новых записей…"
                rawLogs.startsWith(clearedLogsSnapshot) -> {
                    rawLogs.removePrefix(clearedLogsSnapshot).trimStart('\n').ifBlank { "Ожидание новых записей…" }
                }
                else -> {
                    val rawLines = rawLogs.split('\n').filter { it.isNotEmpty() }
                    val tail = clearedLogsTail
                    val minOverlap = minOf(3, tail.size)
                    var dropCount = -1
                    if (tail.isNotEmpty() && rawLines.size >= minOverlap) {
                        for (len in minOf(tail.size, rawLines.size) downTo minOverlap) {
                            val suffix = tail.takeLast(len)
                            for (start in 0..(rawLines.size - len)) {
                                if (rawLines.subList(start, start + len) == suffix) {
                                    dropCount = start + len
                                    break
                                }
                            }
                            if (dropCount >= 0) break
                        }
                    }
                    if (dropCount >= 0) {
                        rawLines.drop(dropCount).joinToString("\n").ifBlank { "Ожидание новых записей…" }
                    } else {
                        clearedLogsSnapshot = ""
                        clearedLogsTail = emptyList()
                        rawLogs.ifBlank { "Журнал появится после подключения к туннелю…" }
                    }
                }
            }
        } else {
            rawLogs.ifBlank { "Журнал появится после подключения к туннелю…" }
        }
        if (nextLogs != lastRenderedLogs) {
            lastRenderedLogs = nextLogs
            logsView.text = nextLogs
        }
    }
}
