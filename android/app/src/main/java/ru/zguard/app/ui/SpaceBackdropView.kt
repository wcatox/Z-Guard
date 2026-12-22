package ru.zguard.app

import android.content.Context
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.Path
import android.graphics.RectF
import android.os.SystemClock
import android.view.View
import kotlin.math.PI
import kotlin.math.sin
import kotlin.random.Random

/**
 * Animated monochrome starfield + drifting cratered asteroids for the Z-Guard Space theme.
 * Halts frame scheduling cleanly when paused or when motion preference is disabled.
 */
class SpaceBackdropView(context: Context) : View(context) {

    private data class Star(
        var x: Float,
        var y: Float,
        val r: Float,
        val baseAlpha: Float,
        val twinkleSpeed: Float,
        val phase: Float,
        val fallSpeed: Float
    )

    private data class Asteroid(
        val left: Float,
        val top: Float,
        val w: Float,
        val h: Float,
        val durSec: Float,
        val delaySec: Float,
        val dx: Float,
        val dy: Float,
        val r0: Float,
        val r1: Float,
        val craters: List<Triple<Float, Float, Float>> // cx, cy, rx (ratio of w/h)
    )

    private val stars: List<Star>
    private val asteroids: List<Asteroid>
    private val starPaint = Paint(Paint.ANTI_ALIAS_FLAG)
    private val rockPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = Color.WHITE
        style = Paint.Style.FILL
    }
    private val craterPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = Color.parseColor("#828282")
        style = Paint.Style.FILL
    }
    private val rockPath = Path()
    private val craterRect = RectF()

    private var warp = 0f
    private var state: String = "disconnected"
    private var motionEnabled: Boolean = true
    private var active: Boolean = false
    private var lastFrameMs: Long = 0L
    private var elapsedSec: Float = 0f

    init {
        setBackgroundColor(Color.BLACK)
        val rng = Random(42027)
        stars = List(88) {
            Star(
                x = rng.nextFloat() * 390f,
                y = rng.nextFloat() * 640f,
                r = rng.nextFloat() * 1.4f + 0.4f,
                baseAlpha = rng.nextFloat() * 0.72f + 0.24f,
                twinkleSpeed = rng.nextFloat() * 2.2f + 0.9f,
                phase = rng.nextFloat() * (2f * PI.toFloat()),
                fallSpeed = rng.nextFloat() * 14f + 4f
            )
        }
        asteroids = listOf(
            Asteroid(18f, 52f, 44f, 34f, 11f, 0f, 4f, 4f, -6f, 4f, listOf(Triple(0.41f, 0.58f, 0.11f), Triple(0.68f, 0.33f, 0.07f))),
            Asteroid(76f, 72f, 16f, 12f, 8f, -2f, -3f, 3f, 0f, 4f, listOf(Triple(0.46f, 0.55f, 0.14f))),
            Asteroid(295f, 76f, 13f, 15f, 9f, -1f, 2f, 4f, 0f, 4f, listOf(Triple(0.56f, 0.55f, 0.18f))),
            Asteroid(214f, 508f, 16f, 12f, 11f, -3.5f, 4f, -3f, 0f, 4f, emptyList()),
            Asteroid(98f, 528f, 11f, 11f, 8.5f, -1.2f, 2f, -3f, 0f, 4f, emptyList())
        )
    }

    fun setTunnelState(newState: String) {
        if (state != newState) {
            state = newState
            if (active) postInvalidateOnAnimation()
        }
    }

    fun setMotionEnabled(enabled: Boolean) {
        if (motionEnabled != enabled) {
            motionEnabled = enabled
            if (!enabled) warp = 0f
            invalidate()
            if (active && enabled) {
                lastFrameMs = SystemClock.uptimeMillis()
                postInvalidateOnAnimation()
            }
        }
    }

    fun setRunning(running: Boolean) {
        if (active == running) return
        active = running
        if (running) {
            lastFrameMs = SystemClock.uptimeMillis()
            postInvalidateOnAnimation()
        }
    }

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        val vw = width.toFloat()
        val vh = height.toFloat()
        if (vw <= 0f || vh <= 0f) return

        val now = SystemClock.uptimeMillis()
        val dt = if (lastFrameMs > 0L) ((now - lastFrameMs).coerceIn(0L, 64L)) / 1000f else 0f
        lastFrameMs = now

        if (active && motionEnabled) {
            elapsedSec += dt
            val targetWarp = when (state) {
                "connecting" -> 1.0f
                "connected" -> 0.16f
                else -> 0.0f
            }
            warp += (targetWarp - warp) * (dt * 3.5f).coerceAtMost(1f)
        } else {
            warp = 0f
        }

        // Uniform cover-like mapping from 390x844 reference sky
        val sx = vw / 390f
        val sy = vh / 844f
        val s = maxOf(sx, sy)
        val ox = (vw - 390f * s) * 0.5f

        for (st in stars) {
            if (active && motionEnabled) {
                st.y += st.fallSpeed * (0.3f + warp * 14f) * dt
                if (st.y > 650f) {
                    st.y = -4f
                }
            }
            val tw = if (motionEnabled) 0.62f + 0.38f * sin(elapsedSec * st.twinkleSpeed + st.phase) else 0.85f
            val alpha = (st.baseAlpha * tw * 255f).toInt().coerceIn(0, 255)
            starPaint.color = Color.argb(alpha, 255, 255, 255)
            val px = ox + st.x * s
            val py = st.y * s
            if (warp > 0.1f) {
                starPaint.style = Paint.Style.STROKE
                starPaint.strokeCap = Paint.Cap.ROUND
                starPaint.strokeWidth = maxOf(0.8f, st.r * 0.8f * s)
                canvas.drawLine(px, py, px, py + warp * 16f * st.r * s, starPaint)
            } else {
                starPaint.style = Paint.Style.FILL
                canvas.drawCircle(px, py, st.r * s, starPaint)
            }
        }

        // Asteroids use scene-aligned fit scaling so they frame the islands nicely
        val fitScale = minOf(vw / 390f, vh / 844f)
        val aox = (vw - 390f * fitScale) * 0.5f
        val aoy = (vh - 844f * fitScale) * 0.5f

        for (a in asteroids) {
            val phase = if (motionEnabled) {
                val cycle = ((elapsedSec - a.delaySec) / a.durSec)
                (0.5f - 0.5f * kotlin.math.cos(cycle * PI.toFloat()))
            } else {
                0f
            }
            val tx = aox + (a.left + a.dx * phase) * fitScale
            val ty = aoy + (a.top + a.dy * phase) * fitScale
            val aw = a.w * fitScale
            val ah = a.h * fitScale
            val rot = a.r0 + (a.r1 - a.r0) * phase

            canvas.save()
            canvas.translate(tx + aw * 0.5f, ty + ah * 0.5f)
            canvas.rotate(rot)
            canvas.translate(-aw * 0.5f, -ah * 0.5f)

            rockPath.reset()
            rockPath.moveTo(aw * 0.18f, ah * 0.39f)
            rockPath.cubicTo(aw * 0.32f, ah * 0.08f, aw * 0.77f, 0f, aw * 0.91f, ah * 0.33f)
            rockPath.cubicTo(aw * 1.02f, ah * 0.64f, aw * 0.73f, ah * 0.94f, aw * 0.36f, ah * 0.92f)
            rockPath.cubicTo(aw * 0.09f, ah * 0.89f, aw * 0.04f, ah * 0.61f, aw * 0.18f, ah * 0.39f)
            rockPath.close()
            canvas.drawPath(rockPath, rockPaint)

            for ((cx, cy, cr) in a.craters) {
                val rx = aw * cr
                val ry = ah * cr * 0.9f
                craterRect.set(aw * cx - rx, ah * cy - ry, aw * cx + rx, ah * cy + ry)
                canvas.drawOval(craterRect, craterPaint)
            }
            canvas.restore()
        }

        if (active && motionEnabled) {
            postInvalidateOnAnimation()
        }
    }
}
