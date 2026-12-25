package ru.zguard.app

import android.content.Context
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.text.TextUtils
import android.view.Gravity
import android.view.MotionEvent
import android.view.View
import android.view.ViewGroup
import android.view.ViewTreeObserver
import android.view.animation.DecelerateInterpolator
import android.view.animation.PathInterpolator
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.TextView

/**
 * Monochrome rounded-top white bottom sheet overlay matching the Z-Guard Space HTML mockup.
 * Supports backdrop fade, slide-up/down animation, grip swipe-to-dismiss, and segmented tabs.
 */
class SpaceSheet(context: Context, private val onClosed: () -> Unit = {}) : FrameLayout(context) {

    private val density = context.resources.displayMetrics.density
    private fun dp(v: Int): Int = (v * density).toInt()

    private val backdrop: View
    private val sheet: LinearLayout
    private val titleView: TextView
    private val subView: TextView
    private val tabsWrap: FrameLayout
    private val tabThumb: View
    private val tabsRow: LinearLayout
    private val bodySlot: FrameLayout
    private val closeBtn: TextView
    private var lastTabIds: List<String> = emptyList()
    private val tabButtons = mutableListOf<Pair<String, TextView>>()
    private var tabClickHandler: ((String) -> Unit)? = null

    var isOpen: Boolean = false
        private set
    var currentName: String = ""
        private set
    var currentTab: String = ""
        private set

    private var pendingPreDraw: ViewTreeObserver.OnPreDrawListener? = null
    private val openCurve = PathInterpolator(0.22f, 1f, 0.36f, 1f)
    private val closeCurve = PathInterpolator(0.4f, 0f, 1f, 1f)
    private var imeBottomPx: Int = 0
    private var sysBottomPx: Int = 0
    private var dragStartY = 0f
    private var dragDy = 0f
    private var isDragging = false

    init {
        visibility = View.GONE
        isClickable = true
        isFocusable = false

        backdrop = View(context).apply {
            setBackgroundColor(Color.argb(170, 0, 0, 0))
            alpha = 0f
            setOnClickListener { close() }
        }
        addView(backdrop, LayoutParams(LayoutParams.MATCH_PARENT, LayoutParams.MATCH_PARENT))

        sheet = LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            background = GradientDrawable().apply {
                setColor(Color.WHITE)
                val r = 30f * density
                cornerRadii = floatArrayOf(r, r, r, r, 0f, 0f, 0f, 0f)
            }
            elevation = 20f * density
            isClickable = true
            isFocusable = false
        }

        // Drag grip handle
        val gripArea = FrameLayout(context).apply {
            setPadding(0, dp(11), 0, dp(6))
            isClickable = true
        }
        val grip = View(context).apply {
            background = GradientDrawable().apply {
                setColor(Color.parseColor("#C2C2C2"))
                cornerRadius = 999f * density
            }
        }
        gripArea.addView(grip, LayoutParams(dp(42), dp(4), Gravity.CENTER))
        gripArea.setOnTouchListener { _, ev ->
            when (ev.actionMasked) {
                MotionEvent.ACTION_DOWN -> {
                    dragStartY = ev.rawY
                    dragDy = 0f
                    isDragging = true
                    sheet.animate().cancel()
                    true
                }
                MotionEvent.ACTION_MOVE -> {
                    if (!isDragging) return@setOnTouchListener false
                    dragDy = (ev.rawY - dragStartY).coerceAtLeast(0f)
                    sheet.translationY = dragDy
                    true
                }
                MotionEvent.ACTION_UP, MotionEvent.ACTION_CANCEL -> {
                    if (!isDragging) return@setOnTouchListener false
                    isDragging = false
                    if (dragDy > dp(90)) {
                        close()
                    } else {
                        sheet.animate()
                            .translationY(0f)
                            .setDuration(200)
                            .setInterpolator(DecelerateInterpolator())
                            .start()
                    }
                    true
                }
                else -> false
            }
        }
        sheet.addView(gripArea, LinearLayout.LayoutParams(LayoutParams.MATCH_PARENT, LayoutParams.WRAP_CONTENT))

        // Header
        val head = LinearLayout(context).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dp(18), dp(4), dp(18), dp(10))
        }
        val titleCol = LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            layoutParams = LinearLayout.LayoutParams(0, LayoutParams.WRAP_CONTENT, 1f)
        }
        titleView = TextView(context).apply {
            textSize = 18f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(Color.parseColor("#0F0F0F"))
            maxLines = 1
            ellipsize = TextUtils.TruncateAt.END
        }
        subView = TextView(context).apply {
            textSize = 11.5f
            setTextColor(Color.parseColor("#5C5C5C"))
            maxLines = 1
            ellipsize = TextUtils.TruncateAt.END
        }
        titleCol.addView(titleView)
        titleCol.addView(subView)

        closeBtn = TextView(context).apply {
            text = "×"
            textSize = 20f
            typeface = Typeface.DEFAULT_BOLD
            gravity = Gravity.CENTER
            setTextColor(Color.parseColor("#0F0F0F"))
            background = GradientDrawable().apply {
                setColor(Color.parseColor("#F2F2F2"))
                shape = GradientDrawable.OVAL
            }
            isClickable = true
            isFocusable = true
            contentDescription = "Закрыть"
            setOnClickListener { close() }
        }
        head.addView(titleCol)
        head.addView(closeBtn, LinearLayout.LayoutParams(dp(32), dp(32)).apply { leftMargin = dp(10) })
        sheet.addView(head, LinearLayout.LayoutParams(LayoutParams.MATCH_PARENT, LayoutParams.WRAP_CONTENT))

        // Hairline divider
        sheet.addView(View(context).apply {
            setBackgroundColor(Color.argb(20, 15, 15, 15))
        }, LinearLayout.LayoutParams(LayoutParams.MATCH_PARENT, 1))

        // Optional animated segmented tabs
        tabsWrap = FrameLayout(context).apply {
            background = GradientDrawable().apply {
                setColor(Color.parseColor("#F2F2F2"))
                cornerRadius = dp(13).toFloat()
            }
            setPadding(dp(4), dp(4), dp(4), dp(4))
            visibility = View.GONE
        }
        tabThumb = View(context).apply {
            background = GradientDrawable().apply {
                setColor(Color.WHITE)
                cornerRadius = dp(9).toFloat()
            }
            elevation = 2f * density
        }
        tabsRow = LinearLayout(context).apply {
            orientation = LinearLayout.HORIZONTAL
            elevation = 3f * density
        }
        tabsWrap.addView(tabThumb, LayoutParams(0, LayoutParams.MATCH_PARENT))
        tabsWrap.addView(tabsRow, LayoutParams(LayoutParams.MATCH_PARENT, LayoutParams.WRAP_CONTENT))
        tabsWrap.addOnLayoutChangeListener { _, _, _, _, _, _, _, _, _ ->
            moveTabThumb(animate = false)
        }
        sheet.addView(
            tabsWrap,
            LinearLayout.LayoutParams(LayoutParams.MATCH_PARENT, LayoutParams.WRAP_CONTENT).apply {
                leftMargin = dp(18)
                rightMargin = dp(18)
                topMargin = dp(10)
            }
        )

        bodySlot = FrameLayout(context).apply {
            layoutParams = LinearLayout.LayoutParams(LayoutParams.MATCH_PARENT, 0, 1f)
        }
        sheet.addView(bodySlot)

        addView(sheet, LayoutParams(LayoutParams.MATCH_PARENT, LayoutParams.MATCH_PARENT, Gravity.BOTTOM))
    }

    override fun onMeasure(widthMeasureSpec: Int, heightMeasureSpec: Int) {
        val h = MeasureSpec.getSize(heightMeasureSpec)
        val availH = (h - imeBottomPx).coerceAtLeast(1)
        val sheetLp = sheet.layoutParams as LayoutParams
        val maxH = (availH * 0.86f).toInt().coerceAtMost(availH)
        if (sheetLp.height != maxH) {
            sheetLp.height = maxH
        }
        val targetBottomMargin = if (imeBottomPx > 0) imeBottomPx else 0
        if (sheetLp.bottomMargin != targetBottomMargin) {
            sheetLp.bottomMargin = targetBottomMargin
        }
        super.onMeasure(widthMeasureSpec, heightMeasureSpec)
    }

    fun applyInsets(sysBottom: Int, imeBottom: Int, imeVisible: Boolean) {
        sysBottomPx = sysBottom
        imeBottomPx = if (imeVisible) imeBottom else 0
        bodySlot.setPadding(0, 0, 0, if (imeVisible) 0 else sysBottomPx)
        requestLayout()
    }

    fun setTitleAndSubtitle(title: String, subtitle: String) {
        titleView.text = title
        subView.text = subtitle
        subView.visibility = if (subtitle.isBlank()) View.GONE else View.VISIBLE
    }

    private fun updateTabStyles() {
        tabButtons.forEach { (id, tv) ->
            val active = id == currentTab
            tv.typeface = if (active) Typeface.DEFAULT_BOLD else Typeface.DEFAULT
            tv.setTextColor(Color.parseColor(if (active) "#0F0F0F" else "#5C5C5C"))
        }
    }

    private fun moveTabThumb(animate: Boolean) {
        val activeBtn = tabButtons.firstOrNull { it.first == currentTab }?.second ?: return
        val w = activeBtn.width
        val h = activeBtn.height
        if (w <= 0 || h <= 0) {
            tabsWrap.post { moveTabThumb(animate = false) }
            return
        }
        val targetX = activeBtn.left.toFloat()
        val lp = tabThumb.layoutParams
        if (lp.width != w || lp.height != h) {
            lp.width = w
            lp.height = h
            tabThumb.layoutParams = lp
        }
        tabThumb.animate().cancel()
        if (animate) {
            tabThumb.animate()
                .translationX(targetX)
                .setDuration(240)
                .setInterpolator(openCurve)
                .start()
        } else {
            tabThumb.translationX = targetX
        }
    }

    fun setTabs(tabs: List<Pair<String, String>>?, activeId: String, onPick: (String) -> Unit) {
        tabClickHandler = onPick
        if (tabs.isNullOrEmpty()) {
            tabsWrap.visibility = View.GONE
            tabsRow.removeAllViews()
            tabButtons.clear()
            lastTabIds = emptyList()
            currentTab = ""
            return
        }
        tabsWrap.visibility = View.VISIBLE
        val nextIds = tabs.map { it.first }
        val sameTabs = nextIds == lastTabIds && tabButtons.size == tabs.size
        val changedActive = currentTab != activeId
        currentTab = activeId
        if (sameTabs) {
            updateTabStyles()
            moveTabThumb(animate = changedActive && isOpen)
            return
        }

        lastTabIds = nextIds
        tabButtons.clear()
        tabsRow.removeAllViews()
        tabs.forEach { (id, label) ->
            val tv = TextView(context).apply {
                text = label
                textSize = 11.5f
                gravity = Gravity.CENTER
                maxLines = 1
                ellipsize = TextUtils.TruncateAt.END
                setPadding(dp(8), dp(8), dp(8), dp(8))
                isClickable = true
                isFocusable = true
                setOnClickListener {
                    if (currentTab != id) {
                        tabClickHandler?.invoke(id)
                    }
                }
            }
            tabButtons += id to tv
            tabsRow.addView(tv, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        }
        updateTabStyles()
        tabsRow.bringToFront()
        tabsWrap.post { moveTabThumb(animate = false) }
    }

    fun setContent(view: View) {
        if (bodySlot.childCount == 1 && bodySlot.getChildAt(0) === view) return
        (view.parent as? ViewGroup)?.removeView(view)
        bodySlot.removeAllViews()
        bodySlot.addView(
            view,
            LayoutParams(LayoutParams.MATCH_PARENT, LayoutParams.MATCH_PARENT)
        )
    }

    private fun clearPendingPreDraw() {
        pendingPreDraw?.let { listener ->
            if (sheet.viewTreeObserver.isAlive) {
                sheet.viewTreeObserver.removeOnPreDrawListener(listener)
            }
        }
        pendingPreDraw = null
    }

    fun open(name: String, tab: String = "") {
        currentName = name
        currentTab = tab
        if (isOpen) return
        isOpen = true
        clearPendingPreDraw()
        backdrop.animate().cancel()
        sheet.animate().cancel()

        // Position completely off-screen BEFORE showing so the sheet never flashes at y=0 for one frame.
        val screenH = resources.displayMetrics.heightPixels.toFloat().coerceAtLeast(dp(640).toFloat())
        val initialY = if (sheet.height > 0) sheet.height.toFloat() else screenH
        backdrop.alpha = 0f
        sheet.translationY = initialY
        visibility = View.VISIBLE

        val startAnim = {
            if (isOpen) {
                val measuredY = sheet.height.toFloat().coerceAtLeast(initialY)
                sheet.translationY = measuredY
                backdrop.animate()
                    .alpha(1f)
                    .setDuration(240)
                    .setInterpolator(DecelerateInterpolator())
                    .start()
                sheet.animate()
                    .translationY(0f)
                    .setDuration(300)
                    .setInterpolator(openCurve)
                    .withLayer()
                    .start()
            }
        }

        if (sheet.height > 0 && !sheet.isLayoutRequested) {
            startAnim()
        } else {
            val listener = object : ViewTreeObserver.OnPreDrawListener {
                override fun onPreDraw(): Boolean {
                    if (sheet.viewTreeObserver.isAlive) {
                        sheet.viewTreeObserver.removeOnPreDrawListener(this)
                    }
                    if (pendingPreDraw === this) pendingPreDraw = null
                    startAnim()
                    return true
                }
            }
            pendingPreDraw = listener
            sheet.viewTreeObserver.addOnPreDrawListener(listener)
        }
    }

    fun close() {
        if (!isOpen) return
        isOpen = false
        clearPendingPreDraw()
        backdrop.animate().cancel()
        sheet.animate().cancel()
        backdrop.animate()
            .alpha(0f)
            .setDuration(190)
            .setInterpolator(closeCurve)
            .start()
        val endY = sheet.height.toFloat().coerceAtLeast(resources.displayMetrics.heightPixels.toFloat())
        sheet.animate()
            .translationY(endY)
            .setDuration(210)
            .setInterpolator(closeCurve)
            .withLayer()
            .withEndAction {
                if (!isOpen) {
                    visibility = View.GONE
                    sheet.translationY = 0f
                    backdrop.alpha = 0f
                    currentName = ""
                    currentTab = ""
                    onClosed()
                }
            }
            .start()
    }
}
