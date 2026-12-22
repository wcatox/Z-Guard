package ru.zguard.app

import android.content.Context
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.view.animation.PathInterpolator
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.TextView

/**
 * Monochrome pill segmented switch with spring-animated white sliding thumb.
 */
class SpaceSegSwitch(
    context: Context,
    private val options: List<Triple<String, String, Float>>, // key, label, weight
    private val textSp: Float = 10.5f,
    private val onPick: (String) -> Unit
) : FrameLayout(context) {

    private val thumb: View
    private val row: LinearLayout
    private val buttons = mutableListOf<Pair<String, TextView>>()
    private var selectedKey: String = options.firstOrNull()?.first.orEmpty()
    private val padPx: Int = (4f * resources.displayMetrics.density).toInt()
    private val thumbCurve = PathInterpolator(0.22f, 1f, 0.36f, 1f)

    init {
        background = GradientDrawable().apply {
            setColor(Color.parseColor("#7B7B7B"))
            cornerRadius = 999f * resources.displayMetrics.density
        }
        setPadding(padPx, padPx, padPx, padPx)

        // Keep thumb strictly behind text labels (elevation=0 prevents Android Z-order covering the row!)
        thumb = View(context).apply {
            background = GradientDrawable().apply {
                setColor(Color.WHITE)
                cornerRadius = 999f * resources.displayMetrics.density
                setStroke(1, Color.argb(26, 0, 0, 0))
            }
            elevation = 0f
        }
        addView(thumb, LayoutParams(0, LayoutParams.MATCH_PARENT))

        row = LinearLayout(context).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        options.forEach { (key, label, weight) ->
            val tv = TextView(context).apply {
                text = label
                textSize = textSp
                typeface = Typeface.DEFAULT_BOLD
                gravity = Gravity.CENTER
                maxLines = 1
                isSingleLine = true
                setTextColor(Color.WHITE)
                isClickable = true
                isFocusable = true
                setOnClickListener {
                    if (selectedKey != key) {
                        setSelected(key, animate = true)
                    }
                    onPick(key)
                }
            }
            buttons += key to tv
            row.addView(tv, LinearLayout.LayoutParams(0, LayoutParams.MATCH_PARENT, weight))
        }
        addView(row, LayoutParams(LayoutParams.MATCH_PARENT, LayoutParams.MATCH_PARENT))
        row.bringToFront()
        addOnLayoutChangeListener { _, _, _, _, _, _, _, _, _ ->
            moveThumb(animate = false)
        }
        updateTextColors()
    }

    fun getButtonViews(): List<View> = buttons.map { it.second }

    fun setSelected(key: String, animate: Boolean = false) {
        if (selectedKey == key) return
        selectedKey = key
        updateTextColors()
        moveThumb(animate)
    }

    private fun updateTextColors() {
        buttons.forEach { (key, tv) ->
            val active = key == selectedKey
            tv.setTextColor(if (active) Color.parseColor("#0F0F0F") else Color.argb(240, 255, 255, 255))
        }
    }

    private fun moveThumb(animate: Boolean) {
        val activeBtn = buttons.firstOrNull { it.first == selectedKey }?.second ?: return
        val w = activeBtn.width
        if (w <= 0) {
            post { moveThumb(animate = false) }
            return
        }
        val targetX = activeBtn.left.toFloat()
        val lp = thumb.layoutParams
        if (lp.width != w) {
            lp.width = w
            thumb.layoutParams = lp
        }
        thumb.animate().cancel()
        if (animate) {
            thumb.animate()
                .translationX(targetX)
                .setDuration(240)
                .setInterpolator(thumbCurve)
                .start()
        } else {
            thumb.translationX = targetX
        }
    }
}
