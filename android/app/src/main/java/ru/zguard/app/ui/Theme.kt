package ru.zguard.app

import android.app.UiModeManager
import android.content.Context
import android.content.res.ColorStateList
import android.content.res.Configuration
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.Drawable
import android.graphics.drawable.GradientDrawable
import android.graphics.drawable.RippleDrawable
import android.text.InputType
import android.view.Gravity
import android.view.MotionEvent
import android.view.View
import android.view.ViewGroup
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.TextView
import android.widget.Toast

/**
 * Z-Guard Space monochrome design tokens.
 * Main canvas: #000000 cosmic void with pure #FFFFFF organic islands & planet horizon.
 * Bottom sheets: #FFFFFF surface, #F2F2F2 soft cards, #0F0F0F ink/primary, #7B7B7B gray accents.
 */
object ZColors {
    // Space canvas & dark terminal
    val BG = Color.BLACK
    val TOPBAR = Color.BLACK
    val NAV = Color.BLACK
    val LOG_BG = Color.parseColor("#0D0D0F")

    // White bottom-sheet monochrome palette
    val SURFACE = Color.parseColor("#F2F2F2")
    val ELEVATED = Color.parseColor("#FFFFFF")
    val SHEET_BG = Color.WHITE
    val SOFT2 = Color.parseColor("#E7E7E7")
    val INPUT = Color.WHITE
    val GRAY = Color.parseColor("#7B7B7B")
    val GRAY_HOVER = Color.parseColor("#626262")
    val BORDER = Color.argb(16, 15, 15, 15)
    val BORDER_STRONG = Color.argb(46, 15, 15, 15)
    val INPUT_BORDER = Color.parseColor("#D5D5D5")

    val T1 = Color.parseColor("#0F0F0F")
    val T2 = Color.parseColor("#5C5C5C")
    val T3 = Color.parseColor("#737373")
    val LABEL_ON_SPACE = Color.parseColor("#9E9E9E")

    val BRAND = Color.parseColor("#0F0F0F")
    val BRAND_INK = Color.WHITE
    val BRAND_FOCUS = Color.argb(160, 255, 255, 255)

    // Semantic monochrome-harmonized muted accents for dialogs/severity
    val WARN = Color.parseColor("#8A5A00")
    val ERR = Color.parseColor("#B42318")
    val STATUS_ON = Color.parseColor("#0F0F0F")
    val STATUS_WAIT = Color.parseColor("#626262")
    val STATUS_OFF = Color.parseColor("#5C5C5C")
}

data class AppEntry(val label: String, val pkg: String, val info: android.content.pm.ApplicationInfo)

internal fun MainActivity.dp(v: Int): Int = (v * resources.displayMetrics.density).toInt()
internal fun MainActivity.dpF(v: Float): Float = v * resources.displayMetrics.density
internal fun MainActivity.sp(base: Float): Float = base + prefs.fontDelta

internal fun MainActivity.isTvMode(): Boolean {
    val um = getSystemService(Context.UI_MODE_SERVICE) as UiModeManager
    return um.currentModeType == Configuration.UI_MODE_TYPE_TELEVISION
}

internal fun MainActivity.makeDpadFocusable(view: View, darkSurface: Boolean = false): View {
    view.isFocusable = true
    view.isFocusableInTouchMode = false
    val ringColor = if (darkSurface) Color.WHITE else Color.parseColor("#0F0F0F")
    view.onFocusChangeListener = View.OnFocusChangeListener { v, hasFocus ->
        if (hasFocus && (isTvMode() || !v.isInTouchMode)) {
            v.foreground = boxBg(Color.TRANSPARENT, ringColor, 2, 12)
            v.elevation = dp(4).toFloat()
        } else {
            v.foreground = null
            v.elevation = 0f
        }
    }
    return view
}

internal fun MainActivity.attachPressFeedback(view: View, animTarget: View = view) {
    view.setOnTouchListener { _, event ->
        when (event.actionMasked) {
            MotionEvent.ACTION_DOWN ->
                animTarget.animate().scaleX(0.96f).scaleY(0.96f).alpha(0.9f).setDuration(80).start()
            MotionEvent.ACTION_UP, MotionEvent.ACTION_CANCEL ->
                animTarget.animate().scaleX(1f).scaleY(1f).alpha(1f).setDuration(130).start()
        }
        false
    }
}

private val tabSlideCurve = android.view.animation.PathInterpolator(0.22f, 1f, 0.36f, 1f)

internal fun MainActivity.switchSubTabAnimated(
    pages: Map<String, View>,
    order: List<String>,
    targetTab: String,
    animate: Boolean = true
) {
    val currentId = pages.entries.firstOrNull { it.value.visibility == View.VISIBLE }?.key
    if (currentId == targetTab) return
    val prevIdx = order.indexOf(currentId)
    val nextIdx = order.indexOf(targetTab)
    val slideDir = when {
        prevIdx < 0 || nextIdx < 0 -> 0f
        nextIdx > prevIdx -> dpF(18f)
        else -> -dpF(18f)
    }

    pages.forEach { (id, v) ->
        v.animate().cancel()
        if (id == targetTab) {
            v.visibility = View.VISIBLE
            if (animate && currentId != null && slideDir != 0f) {
                v.alpha = 0f
                v.translationX = slideDir
                v.animate()
                    .alpha(1f)
                    .translationX(0f)
                    .setDuration(220)
                    .setInterpolator(tabSlideCurve)
                    .withEndAction {
                        v.alpha = 1f
                        v.translationX = 0f
                    }
                    .start()
            } else {
                v.alpha = 1f
                v.translationX = 0f
            }
        } else {
            v.visibility = View.GONE
            v.alpha = 1f
            v.translationX = 0f
        }
    }
}

internal fun MainActivity.linkHorizontalFocus(vararg views: View) {
    for (i in views.indices) {
        if (views[i].id == View.NO_ID) views[i].id = View.generateViewId()
    }
    for (i in views.indices) {
        if (i > 0) views[i].nextFocusLeftId = views[i - 1].id
        if (i < views.size - 1) views[i].nextFocusRightId = views[i + 1].id
    }
}

internal fun MainActivity.boxBg(
    fill: Int,
    strokeColor: Int = ZColors.BORDER,
    strokeDp: Int = 1,
    radiusDp: Int = 14
) = GradientDrawable().apply {
    setColor(fill)
    cornerRadius = dp(radiusDp).toFloat()
    if (strokeDp > 0 && strokeColor != Color.TRANSPARENT) {
        setStroke(dp(strokeDp), strokeColor)
    }
}

internal fun MainActivity.rippleDrawable(
    fill: Int,
    strokeColor: Int = ZColors.BORDER,
    radiusDp: Int = 12,
    darkRipple: Boolean = true
): Drawable {
    val content = boxBg(fill, strokeColor, 1, radiusDp)
    val rippleColor = if (darkRipple) Color.argb(30, 15, 15, 15) else Color.argb(50, 255, 255, 255)
    return RippleDrawable(ColorStateList.valueOf(rippleColor), content, content)
}

internal fun MainActivity.dividerView(): View = View(this).apply {
    setBackgroundColor(Color.argb(20, 15, 15, 15))
    layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 1)
}

/** Monochrome soft card (#F2F2F2, rounded 18dp) for white bottom sheets. */
internal fun MainActivity.cardLayout(): LinearLayout = LinearLayout(this).apply {
    orientation = LinearLayout.VERTICAL
    setPadding(dp(14), dp(12), dp(14), dp(13))
    background = boxBg(ZColors.SURFACE, ZColors.BORDER, 1, 18)
}

internal fun MainActivity.sectionTitle(txt: String): TextView = TextView(this).apply {
    text = txt
    textSize = sp(10f)
    typeface = Typeface.DEFAULT_BOLD
    setTextColor(Color.parseColor("#6B6B6B"))
    letterSpacing = 0.08f
}

internal fun MainActivity.sheetNote(txt: String): TextView = TextView(this).apply {
    text = txt
    textSize = sp(11f)
    setTextColor(Color.parseColor("#444444"))
    setPadding(dp(11), dp(8), dp(10), dp(8))
    background = android.graphics.drawable.LayerDrawable(
        arrayOf(
            boxBg(Color.parseColor("#F5F5F5"), Color.TRANSPARENT, 0, 10),
            GradientDrawable().apply {
                setColor(Color.parseColor("#0F0F0F"))
            }
        )
    ).apply {
        setLayerInset(1, 0, 0, 0, 0)
        setLayerWidth(1, dp(3))
        setLayerGravity(1, Gravity.START or Gravity.FILL_VERTICAL)
    }
}

/** White input field with subtle gray border for Space bottom sheets. */
internal fun MainActivity.darkInput(hintText: String, minLinesCount: Int = 1, mono: Boolean = false): EditText =
    EditText(this).apply {
        hint = hintText
        setHintTextColor(Color.parseColor("#9A9A9A"))
        setTextColor(ZColors.T1)
        textSize = sp(if (mono) 11.5f else 12.5f)
        if (mono) typeface = Typeface.MONOSPACE
        background = boxBg(Color.WHITE, ZColors.INPUT_BORDER, 1, 12)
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

internal fun MainActivity.actionButton(
    label: String,
    primary: Boolean = false,
    onClick: () -> Unit
): TextView = TextView(this).apply {
    text = label
    textSize = sp(12.2f)
    typeface = Typeface.DEFAULT_BOLD
    gravity = Gravity.CENTER
    setTextColor(if (primary) Color.WHITE else ZColors.T1)
    background = if (primary) {
        rippleDrawable(ZColors.BRAND, Color.TRANSPARENT, 13, darkRipple = false)
    } else {
        rippleDrawable(Color.WHITE, ZColors.BORDER_STRONG, 13, darkRipple = true)
    }
    setPadding(dp(12), dp(11), dp(12), dp(11))
    isClickable = true
    isFocusable = true
    setOnClickListener { onClick() }
    makeDpadFocusable(this)
    attachPressFeedback(this)
}

internal fun MainActivity.smallPill(
    label: String,
    active: Boolean = false,
    onClick: () -> Unit
): TextView = TextView(this).apply {
    text = label
    textSize = sp(10.8f)
    typeface = Typeface.DEFAULT_BOLD
    maxLines = 1
    ellipsize = android.text.TextUtils.TruncateAt.END
    gravity = Gravity.CENTER
    setTextColor(if (active) Color.WHITE else Color.parseColor("#333333"))
    setPadding(dp(10), dp(6), dp(10), dp(6))
    background = boxBg(
        if (active) ZColors.T1 else Color.WHITE,
        if (active) ZColors.T1 else ZColors.BORDER_STRONG,
        1,
        999
    )
    isClickable = true
    isFocusable = true
    setOnClickListener { onClick() }
    makeDpadFocusable(this)
    attachPressFeedback(this)
}

internal fun MainActivity.lpMatch(topDp: Int = 0, bottomDp: Int = 0): LinearLayout.LayoutParams =
    LinearLayout.LayoutParams(
        ViewGroup.LayoutParams.MATCH_PARENT,
        ViewGroup.LayoutParams.WRAP_CONTENT
    ).apply {
        topMargin = dp(topDp)
        bottomMargin = dp(bottomDp)
    }

internal fun MainActivity.fmtBytes(b: Long): String = when {
    b < 1024 -> "$b Б"
    b < 1024 * 1024 -> "${b / 1024} КБ"
    b < 1024L * 1024L * 1024L -> String.format("%.1f МБ", b / (1024.0 * 1024.0))
    else -> String.format("%.2f ГБ", b / (1024.0 * 1024.0 * 1024.0))
}

internal fun MainActivity.fmtSpeedMbps(bytesPerSec: Long): String {
    val mbps = (bytesPerSec * 8.0) / 1_000_000.0
    return if (mbps >= 100.0) String.format("%.0f Мбит/с", mbps)
    else String.format("%.1f Мбит/с", mbps)
}

internal fun fmtDuration(seconds: Long): String {
    val s = seconds.coerceAtLeast(0L)
    val h = s / 3600
    val m = (s % 3600) / 60
    val sec = s % 60
    return String.format("%02d:%02d:%02d", h, m, sec)
}

internal fun MainActivity.toast(msg: String) {
    Toast.makeText(this, msg, Toast.LENGTH_SHORT).show()
}
