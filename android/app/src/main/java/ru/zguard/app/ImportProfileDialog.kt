package ru.zguard.app

import android.app.Dialog
import android.content.ClipboardManager
import android.content.Context
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.ColorDrawable
import android.graphics.drawable.GradientDrawable
import android.graphics.drawable.StateListDrawable
import android.text.InputType
import android.view.Gravity
import android.view.ViewGroup
import android.view.Window
import android.view.WindowManager
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.TextView
import android.widget.Toast

object ImportProfileDialog {

    fun show(
        ctx: Context,
        currentLink: String,
        onSave: (String) -> Unit
    ): Dialog {
        val dialog = Dialog(ctx)
        dialog.requestWindowFeature(Window.FEATURE_NO_TITLE)
        dialog.window?.setBackgroundDrawable(ColorDrawable(Color.TRANSPARENT))
        dialog.setCancelable(true)
        dialog.setCanceledOnTouchOutside(true)

        val d: (Int) -> Int = { value -> dp(ctx, value) }

        val root = LinearLayout(ctx).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(d(20), d(20), d(20), d(18))
            background = GradientDrawable().apply {
                setColor(Color.WHITE)
                cornerRadius = d(22).toFloat()
            }
            layoutParams = ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            )
        }

        val title = TextView(ctx).apply {
            text = "Импорт профиля"
            textSize = 18f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(Color.parseColor("#0F0F0F"))
        }
        val subtitle = TextView(ctx).apply {
            text = "Вставьте ссылку zguard:// из панели сервера"
            textSize = 12f
            setTextColor(Color.parseColor("#5C5C5C"))
            setPadding(0, d(2), 0, d(12))
        }
        root.addView(title)
        root.addView(subtitle)

        val input = EditText(ctx).apply {
            hint = "zguard://..."
            setHintTextColor(Color.parseColor("#9A9A9A"))
            setTextColor(Color.parseColor("#0F0F0F"))
            textSize = 12f
            typeface = Typeface.MONOSPACE
            minLines = 3
            maxLines = 5
            gravity = Gravity.TOP or Gravity.START
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE
            setPadding(d(12), d(10), d(12), d(10))
            background = GradientDrawable().apply {
                setColor(Color.parseColor("#F2F2F2"))
                cornerRadius = d(14).toFloat()
                setStroke(d(1), Color.parseColor("#D5D5D5"))
            }
            if (currentLink.isNotBlank()) {
                setText(currentLink)
            }
        }
        root.addView(input, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT
        ).apply { bottomMargin = d(10) })

        val pasteBtn = Button(ctx).apply {
            text = "Вставить из буфера"
            isAllCaps = false
            textSize = 12.5f
            setTextColor(Color.parseColor("#0F0F0F"))
            background = createButtonBg(ctx, Color.parseColor("#F2F2F2"), Color.parseColor("#E0E0E0"))
            setOnClickListener {
                val cm = ctx.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                val text = try {
                    val clip = cm?.primaryClip
                    if (clip != null && clip.itemCount > 0) {
                        clip.getItemAt(0)?.coerceToText(ctx)?.toString()?.trim().orEmpty()
                    } else {
                        ""
                    }
                } catch (_: Exception) {
                    ""
                }
                if (text.isNotEmpty()) {
                    input.setText(text)
                    input.setSelection(text.length)
                } else {
                    Toast.makeText(ctx, "Буфер обмена пуст", Toast.LENGTH_SHORT).show()
                }
            }
        }
        root.addView(pasteBtn, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            d(42)
        ).apply { bottomMargin = d(10) })

        val btnRow = LinearLayout(ctx).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        val cancelBtn = Button(ctx).apply {
            text = "Отмена"
            isAllCaps = false
            textSize = 13f
            setTextColor(Color.parseColor("#0F0F0F"))
            background = createButtonBg(ctx, Color.WHITE, Color.parseColor("#EEEEEE"), Color.parseColor("#D5D5D5"))
            layoutParams = LinearLayout.LayoutParams(0, d(44), 1f).apply { rightMargin = d(5) }
            setOnClickListener { dialog.dismiss() }
        }
        val saveBtn = Button(ctx).apply {
            text = "Сохранить"
            isAllCaps = false
            textSize = 13f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(Color.WHITE)
            background = createButtonBg(ctx, Color.parseColor("#0F0F0F"), Color.parseColor("#2A2A2A"))
            layoutParams = LinearLayout.LayoutParams(0, d(44), 1f).apply { leftMargin = d(5) }
            setOnClickListener {
                val link = input.text.toString().trim()
                if (link.isBlank()) {
                    Toast.makeText(ctx, "Вставьте ссылку zguard://", Toast.LENGTH_SHORT).show()
                } else {
                    onSave(link)
                    dialog.dismiss()
                }
            }
        }
        btnRow.addView(cancelBtn)
        btnRow.addView(saveBtn)
        root.addView(btnRow)

        dialog.setContentView(root)
        dialog.window?.apply {
            setDimAmount(0.72f)
            setLayout(WindowManager.LayoutParams.MATCH_PARENT, WindowManager.LayoutParams.WRAP_CONTENT)
            setGravity(Gravity.CENTER)
        }
        dialog.show()
        return dialog
    }

    private fun dp(ctx: Context, value: Int): Int =
        (value * ctx.resources.displayMetrics.density).toInt()

    private fun createButtonBg(
        ctx: Context,
        normal: Int,
        pressed: Int,
        stroke: Int = Color.TRANSPARENT
    ): StateListDrawable {
        val radius = dp(ctx, 13).toFloat()
        return StateListDrawable().apply {
            addState(intArrayOf(android.R.attr.state_pressed), GradientDrawable().apply {
                setColor(pressed)
                cornerRadius = radius
                if (stroke != Color.TRANSPARENT) setStroke(dp(ctx, 1), stroke)
            })
            addState(intArrayOf(), GradientDrawable().apply {
                setColor(normal)
                cornerRadius = radius
                if (stroke != Color.TRANSPARENT) setStroke(dp(ctx, 1), stroke)
            })
        }
    }
}
