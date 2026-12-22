package ru.zguard.app

import android.content.Context
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.DashPathEffect
import android.graphics.Matrix
import android.graphics.Paint
import android.graphics.Path
import android.graphics.PathMeasure
import android.graphics.RadialGradient
import android.graphics.RectF
import android.graphics.Shader
import android.os.SystemClock
import android.view.View
import kotlin.math.min

/**
 * Exact closed Catmull-Rom spline builder matching the Z-Guard Space HTML mockup.
 */
internal object SpaceShapes {
    val HERO = listOf(
        29f to 19f, 134f to 19f, 242f to 2f, 303f to 20f, 328f to 73f,
        360f to 121f, 356f to 192f, 298f to 224f, 210f to 222f, 165f to 262f,
        95f to 279f, 32f to 258f, 5f to 194f, 23f to 84f
    )
    val POWER = listOf(
        60f to 8f, 100f to 24f, 114f to 62f, 98f to 102f,
        58f to 114f, 20f to 98f, 6f to 58f, 22f to 22f
    )
    val SETTINGS = listOf(
        28f to 4f, 46f to 10f, 52f to 24f, 45f to 39f,
        28f to 44f, 11f to 39f, 4f to 24f, 10f to 10f
    )
    val ROUTES = listOf(
        44f to 8f, 67f to 14f, 80f to 36f, 75f to 62f,
        54f to 78f, 28f to 76f, 10f to 56f, 12f to 28f
    )
    val ROUTES_CRATER = listOf(
        27f to 4f, 45f to 11f, 50f to 27f, 44f to 44f,
        27f to 50f, 10f to 44f, 4f to 27f, 9f to 11f
    )
    val ADD_PROFILE = listOf(
        36f to 5f, 59f to 14f, 67f to 36f, 58f to 58f,
        36f to 67f, 14f to 58f, 5f to 36f, 14f to 14f
    )
    val DUAL_PEANUT = listOf(
        42f to 6f, 82f to 12f, 122f to 5f, 155f to 16f, 158f to 42f,
        150f to 66f, 122f to 77f, 82f to 70f, 42f to 77f, 12f to 66f,
        6f to 42f, 12f to 16f
    )
    val APPS = listOf(
        27f to 4f, 45f to 11f, 50f to 27f, 45f to 43f,
        27f to 50f, 9f to 43f, 4f to 27f, 9f to 11f
    )
    val AI = listOf(
        27f to 4f, 45f to 11f, 50f to 27f, 45f to 43f,
        27f to 50f, 9f to 43f, 4f to 27f, 9f to 11f
    )

    fun buildSplinePath(
        pts: List<Pair<Float, Float>>,
        vbW: Float,
        vbH: Float,
        dstW: Float,
        dstH: Float,
        out: Path = Path()
    ): Path {
        out.reset()
        val n = pts.size
        if (n < 3) return out
        val sx = dstW / vbW
        val sy = dstH / vbH
        val k = 1f / 6f
        out.moveTo(pts[0].first * sx, pts[0].second * sy)
        for (i in 0 until n) {
            val p0 = pts[(i - 1 + n) % n]
            val p1 = pts[i]
            val p2 = pts[(i + 1) % n]
            val p3 = pts[(i + 2) % n]
            val c1x = (p1.first + (p2.first - p0.first) * k) * sx
            val c1y = (p1.second + (p2.second - p0.second) * k) * sy
            val c2x = (p2.first - (p3.first - p1.first) * k) * sx
            val c2y = (p2.second - (p3.second - p1.second) * k) * sy
            out.cubicTo(c1x, c1y, c2x, c2y, p2.first * sx, p2.second * sy)
        }
        out.close()
        return out
    }
}

/**
 * Renders any organic spline island from [SpaceShapes], optional hero craters,
 * soft elevation shadow, and animated Power halos.
 */
class SpaceBlobView(
    context: Context,
    private val pts: List<Pair<Float, Float>>,
    private val vbW: Float,
    private val vbH: Float,
    initialFill: Int = Color.WHITE,
    private val hasShadow: Boolean = true,
    private val drawHeroCraters: Boolean = false,
    private val isPower: Boolean = false
) : View(context) {

    private val path = Path()
    private val shadowPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = Color.argb(120, 0, 0, 0)
        style = Paint.Style.FILL
    }
    private val fillPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = initialFill
        style = Paint.Style.FILL
    }
    private val craterPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = Color.parseColor("#7C7C7C")
        style = Paint.Style.FILL
    }
    private val haloPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE
        strokeCap = Paint.Cap.ROUND
        color = Color.parseColor("#111111")
    }
    private val tmpPath = Path()
    private val tmpRect = RectF()
    private val tmpMatrix = Matrix()

    private var powerState: String = "disconnected"
    private var motionEnabled: Boolean = true
    private var active: Boolean = false
    private var animStartMs: Long = 0L

    fun setFillColor(color: Int) {
        if (fillPaint.color != color) {
            fillPaint.color = color
            invalidate()
        }
    }

    fun setPowerState(state: String) {
        if (powerState != state) {
            powerState = state
            animStartMs = SystemClock.uptimeMillis()
            invalidate()
            if (isPower && active && motionEnabled && (state == "connecting" || state == "connected")) {
                postInvalidateOnAnimation()
            }
        }
    }

    fun setMotionEnabled(enabled: Boolean) {
        motionEnabled = enabled
        invalidate()
        if (isPower && active && enabled && (powerState == "connecting" || powerState == "connected")) {
            postInvalidateOnAnimation()
        }
    }

    fun setRunning(running: Boolean) {
        active = running
        if (running && isPower && motionEnabled && (powerState == "connecting" || powerState == "connected")) {
            animStartMs = SystemClock.uptimeMillis()
            postInvalidateOnAnimation()
        }
    }

    override fun onSizeChanged(w: Int, h: Int, oldw: Int, oldh: Int) {
        super.onSizeChanged(w, h, oldw, oldh)
        SpaceShapes.buildSplinePath(pts, vbW, vbH, w.toFloat(), h.toFloat(), path)
    }

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        val w = width.toFloat()
        val h = height.toFloat()
        if (w <= 0f || h <= 0f) return

        val density = resources.displayMetrics.density
        if (hasShadow) {
            canvas.save()
            canvas.translate(0f, 5f * density)
            canvas.drawPath(path, shadowPaint)
            canvas.restore()
        }

        if (isPower && (powerState == "connecting" || powerState == "connected")) {
            val tSec = (SystemClock.uptimeMillis() - animStartMs) / 1000f
            if (powerState == "connecting") {
                haloPaint.strokeWidth = 2.6f * (w / vbW)
                haloPaint.color = Color.argb(198, 17, 17, 17)
                val dashLen = 18f * (w / vbW)
                val gapLen = 14f * (w / vbW)
                val phase = if (motionEnabled) tSec * 40f * (w / vbW) else 0f
                haloPaint.pathEffect = DashPathEffect(floatArrayOf(dashLen, gapLen), -phase)
                canvas.drawPath(path, haloPaint)
                haloPaint.pathEffect = null
            } else if (powerState == "connected") {
                val p = if (motionEnabled) (tSec / 2.2f) % 1f else 0.15f
                val scale = 0.98f + 0.18f * p
                val alpha = ((1f - p) * 0.52f * 255f).toInt().coerceIn(0, 255)
                haloPaint.strokeWidth = 2.5f * (w / vbW)
                haloPaint.color = Color.argb(alpha, 17, 17, 17)
                haloPaint.pathEffect = null
                tmpMatrix.setScale(scale, scale, w * 0.5f, h * 0.5f)
                path.transform(tmpMatrix, tmpPath)
                canvas.drawPath(tmpPath, haloPaint)
            }
        }

        canvas.drawPath(path, fillPaint)

        if (drawHeroCraters) {
            canvas.save()
            canvas.clipPath(path)
            val sx = w / vbW
            val sy = h / vbH

            // Crater 1: rotated ellipse at (34, 264)
            canvas.save()
            canvas.translate(34f * sx, 264f * sy)
            canvas.rotate(-24f)
            tmpRect.set(-8f * sx, -4.6f * sy, 8f * sx, 4.6f * sy)
            craterPaint.alpha = 255
            canvas.drawOval(tmpRect, craterPaint)
            canvas.restore()

            // Crater 2: pebble around (126, 266)
            tmpPath.reset()
            tmpPath.moveTo(126f * sx, 266f * sy)
            tmpPath.cubicTo(135f * sx, 256f * sy, 154f * sx, 252f * sy, 162f * sx, 259f * sy)
            tmpPath.cubicTo(167f * sx, 264f * sy, 158f * sx, 274f * sy, 145f * sx, 279f * sy)
            tmpPath.cubicTo(131f * sx, 283f * sy, 121f * sx, 273f * sy, 126f * sx, 266f * sy)
            tmpPath.close()
            craterPaint.alpha = 255
            canvas.drawPath(tmpPath, craterPaint)

            // Crater 3: pebble around (278, 96)
            tmpPath.reset()
            tmpPath.moveTo(278f * sx, 96f * sy)
            tmpPath.cubicTo(290f * sx, 90f * sy, 310f * sx, 95f * sy, 318f * sx, 106f * sy)
            tmpPath.cubicTo(320f * sx, 110f * sy, 308f * sx, 115f * sy, 295f * sx, 111f * sy)
            tmpPath.cubicTo(282f * sx, 108f * sy, 274f * sx, 100f * sy, 278f * sx, 96f * sy)
            tmpPath.close()
            craterPaint.alpha = 224
            canvas.drawPath(tmpPath, craterPaint)
            canvas.restore()
        }

        if (isPower && active && motionEnabled && (powerState == "connecting" || powerState == "connected")) {
            postInvalidateOnAnimation()
        }
    }
}

/**
 * Rotating monochrome planetary horizon with dashed orbit track, sweeping shield arc,
 * radar pulses, rotating continents, and soft white HUD veil.
 */
class SpacePlanetView(context: Context) : View(context) {

    private val discPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = Color.WHITE
        style = Paint.Style.FILL
    }
    private val glowPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = Color.argb(46, 255, 255, 255)
        style = Paint.Style.FILL
    }
    private val orbitPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE
        color = Color.argb(72, 255, 255, 255)
    }
    private val shieldPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE
        strokeCap = Paint.Cap.ROUND
        color = Color.argb(242, 255, 255, 255)
    }
    private val radarPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE
        color = Color.argb(140, 255, 255, 255)
    }
    private val continentPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.FILL
        color = Color.parseColor("#828282")
    }
    private val veilPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.FILL
    }
    private val clipPath = Path()
    private val shieldPath = Path()
    private val shieldSeg = Path()
    private val shieldMeasure = PathMeasure()
    private val tmpPath = Path()
    private val tmpRect = RectF()
    private val veilMatrix = Matrix()

    private var tunnelState: String = "disconnected"
    private var motionEnabled: Boolean = true
    private var active: Boolean = false
    private var spinOffset: Float = 0f
    private var shieldProgress: Float = 0f
    private var elapsedSec: Float = 0f
    private var lastFrameMs: Long = 0L

    fun setTunnelState(state: String) {
        if (tunnelState != state) {
            tunnelState = state
            if (active) postInvalidateOnAnimation() else invalidate()
        }
    }

    fun setMotionEnabled(enabled: Boolean) {
        motionEnabled = enabled
        if (active && enabled) {
            lastFrameMs = SystemClock.uptimeMillis()
            postInvalidateOnAnimation()
        } else {
            invalidate()
        }
    }

    fun setRunning(running: Boolean) {
        active = running
        if (running) {
            lastFrameMs = SystemClock.uptimeMillis()
            postInvalidateOnAnimation()
        }
    }

    private fun drawContinentStrip(canvas: Canvas, s: Float, ox: Float, oy: Float) {
        fun drawP(alpha: Int, build: (Path) -> Unit) {
            tmpPath.reset()
            build(tmpPath)
            continentPaint.alpha = alpha
            canvas.save()
            canvas.translate(ox, oy)
            canvas.scale(s, s)
            canvas.drawPath(tmpPath, continentPaint)
            canvas.restore()
        }

        drawP(255) { p ->
            p.moveTo(18f, 118f)
            p.cubicTo(48f, 86f, 118f, 76f, 162f, 100f)
            p.cubicTo(182f, 110f, 166f, 142f, 126f, 148f)
            p.cubicTo(86f, 154f, 48f, 182f, 18f, 162f)
            p.cubicTo(2f, 150f, 4f, 134f, 18f, 118f)
            p.close()
        }
        drawP(184) { p ->
            p.moveTo(214f, 196f)
            p.cubicTo(248f, 168f, 324f, 156f, 368f, 178f)
            p.cubicTo(398f, 194f, 380f, 234f, 328f, 240f)
            p.cubicTo(276f, 246f, 216f, 262f, 200f, 232f)
            p.cubicTo(192f, 216f, 200f, 206f, 214f, 196f)
            p.close()
        }
        drawP(224) { p ->
            p.moveTo(598f, 148f)
            p.cubicTo(640f, 116f, 732f, 106f, 792f, 136f)
            p.cubicTo(826f, 154f, 812f, 204f, 750f, 212f)
            p.cubicTo(690f, 220f, 612f, 238f, 582f, 200f)
            p.cubicTo(566f, 180f, 580f, 162f, 598f, 148f)
            p.close()
        }
        continentPaint.alpha = 132
        canvas.save()
        canvas.translate(ox + 458f * s, oy + 236f * s)
        canvas.rotate(-6f)
        tmpRect.set(-44f * s, -18f * s, 44f * s, 18f * s)
        canvas.drawOval(tmpRect, continentPaint)
        canvas.restore()

        continentPaint.alpha = 148
        canvas.save()
        canvas.translate(ox + 838f * s, oy + 64f * s)
        canvas.rotate(14f)
        tmpRect.set(-28f * s, -15f * s, 28f * s, 15f * s)
        canvas.drawOval(tmpRect, continentPaint)
        canvas.restore()

        continentPaint.alpha = 128
        canvas.save()
        canvas.translate(ox + 144f * s, oy + 48f * s)
        canvas.rotate(-14f)
        tmpRect.set(-20f * s, -10f * s, 20f * s, 10f * s)
        canvas.drawOval(tmpRect, continentPaint)
        canvas.restore()
    }

    override fun onSizeChanged(w: Int, h: Int, oldw: Int, oldh: Int) {
        super.onSizeChanged(w, h, oldw, oldh)
        if (w <= 0 || h <= 0) return
        val s = min(w / 390f, h / 282f)
        val cx = w * 0.5f
        val cy = (44f + 450f) * s
        val r = 450f * s

        clipPath.reset()
        clipPath.addCircle(cx, cy, r, Path.Direction.CW)

        val shieldR = 462f * s
        val oval = RectF(cx - shieldR, cy - shieldR, cx + shieldR, cy + shieldR)
        shieldPath.reset()
        // Top arc spanning roughly the visible horizon (-117 deg to -63 deg)
        shieldPath.addArc(oval, -117f, 54f)
        shieldMeasure.setPath(shieldPath, false)

        val veil = RadialGradient(
            cx,
            (44f + 118f) * s,
            240f * s,
            intArrayOf(
                Color.argb(242, 255, 255, 255),
                Color.argb(188, 255, 255, 255),
                Color.argb(0, 255, 255, 255)
            ),
            floatArrayOf(0f, 0.56f, 1f),
            Shader.TileMode.CLAMP
        )
        veilMatrix.setScale(1.1f, 0.65f, cx, (44f + 118f) * s)
        veil.setLocalMatrix(veilMatrix)
        veilPaint.shader = veil
    }

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        val w = width.toFloat()
        val h = height.toFloat()
        if (w <= 0f || h <= 0f) return

        val now = SystemClock.uptimeMillis()
        val dt = if (lastFrameMs > 0L) ((now - lastFrameMs).coerceIn(0L, 64L)) / 1000f else 0f
        lastFrameMs = now

        val connected = tunnelState == "connected"
        val connecting = tunnelState == "connecting"

        val targetShield = if (connected) 1f else 0f
        if (active) {
            shieldProgress += (targetShield - shieldProgress) * (dt * 3.2f).coerceAtMost(1f)
            if (motionEnabled) {
                elapsedSec += dt
                val rate = if (connecting) 4.2f else if (connected) 2.4f else 1.0f
                spinOffset = (spinOffset + (900f / 56f) * rate * dt) % 900f
            }
        } else {
            shieldProgress = targetShield
        }

        val s = min(w / 390f, h / 282f)
        val cx = w * 0.5f
        val cy = (44f + 450f) * s
        val r = 450f * s

        // Outer soft halo
        glowPaint.color = Color.argb(if (connected) 82 else 42, 255, 255, 255)
        canvas.drawCircle(cx, cy, r + 14f * s, glowPaint)

        // Radar rings when connected
        if (connected && motionEnabled) {
            for (offset in listOf(0f, 1.4f)) {
                val p = ((elapsedSec + offset) / 2.8f) % 1f
                val rr = (462f + p * 46f) * s
                val alpha = ((1f - p) * 0.48f * 255f).toInt().coerceIn(0, 255)
                radarPaint.strokeWidth = 1.2f * s
                radarPaint.color = Color.argb(alpha, 255, 255, 255)
                canvas.drawCircle(cx, cy, rr, radarPaint)
            }
        }

        // Dashed orbital track
        orbitPaint.strokeWidth = 1.25f * s
        orbitPaint.color = Color.argb(if (connected) 144 else 72, 255, 255, 255)
        orbitPaint.pathEffect = DashPathEffect(floatArrayOf(4f * s, 7f * s), 0f)
        canvas.drawCircle(cx, cy, 476f * s, orbitPaint)
        orbitPaint.pathEffect = null

        // Sweeping solid shield arc
        if (shieldProgress > 0.01f) {
            val len = shieldMeasure.length
            val drawLen = len * shieldProgress
            val start = (len - drawLen) * 0.5f
            shieldSeg.reset()
            shieldMeasure.getSegment(start, start + drawLen, shieldSeg, true)
            shieldPaint.strokeWidth = 2.4f * s
            shieldPaint.alpha = (shieldProgress * 245f).toInt().coerceIn(0, 255)
            canvas.drawPath(shieldSeg, shieldPaint)
        }

        // White planet disc + clipped rotating continents + soft HUD veil
        canvas.drawCircle(cx, cy, r, discPaint)
        canvas.save()
        canvas.clipPath(clipPath)
        val stripStart = cx - r - spinOffset * s
        val stripY = 48f * s
        drawContinentStrip(canvas, s, stripStart, stripY)
        drawContinentStrip(canvas, s, stripStart + 900f * s, stripY)
        canvas.drawRect(0f, 44f * s, w, h, veilPaint)
        canvas.restore()

        val needNextFrame = active && (motionEnabled || kotlin.math.abs(targetShield - shieldProgress) > 0.01f)
        if (needNextFrame) {
            postInvalidateOnAnimation()
        }
    }
}
