package com.skywalker.vpn

import android.content.Context
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.Path
import android.util.AttributeSet
import android.view.View
import kotlin.math.max

/**
 * Last minute of download / upload speed as two lines. Download is the solid
 * line, upload the lighter one; the scale follows the busiest second shown.
 */
class SpeedChartView @JvmOverloads constructor(
    context: Context,
    attrs: AttributeSet? = null,
) : View(context, attrs) {

    private var points: List<Pair<Long, Long>> = emptyList()
    private val density = resources.displayMetrics.density

    private val down = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE; strokeWidth = 2.5f * density; color = Color.rgb(0x1E, 0x6F, 0xD9)
        strokeJoin = Paint.Join.ROUND
    }
    private val up = Paint(down).apply { color = Color.rgb(0x8F, 0xB8, 0xEE); strokeWidth = 1.75f * density }
    private val grid = Paint().apply { color = Color.argb(40, 128, 128, 128); strokeWidth = density }

    init {
        contentDescription = context.getString(R.string.chart_description)
    }

    fun setData(history: List<Pair<Long, Long>>) {
        points = history
        invalidate()
    }

    override fun onDraw(canvas: Canvas) {
        val w = width.toFloat()
        val h = height.toFloat()
        val pad = up.strokeWidth
        canvas.drawLine(0f, h - pad, w, h - pad, grid)
        canvas.drawLine(0f, h / 2, w, h / 2, grid)
        if (points.size < 2) return
        val peak = max(1L, points.maxOf { max(it.first, it.second) }).toFloat()
        val step = w / (Vpn.HISTORY - 1)
        val offset = (Vpn.HISTORY - points.size) * step
        fun path(sel: (Pair<Long, Long>) -> Long) = Path().apply {
            points.forEachIndexed { i, p ->
                val x = offset + i * step
                val y = h - pad - (sel(p) / peak) * (h - 2 * pad)
                if (i == 0) moveTo(x, y) else lineTo(x, y)
            }
        }
        canvas.drawPath(path { it.second }, up)
        canvas.drawPath(path { it.first }, down)
    }
}
