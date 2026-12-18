package ru.zguard.app

import android.app.Dialog
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.graphics.Color
import android.graphics.drawable.ColorDrawable
import android.graphics.drawable.GradientDrawable
import android.os.Build
import android.text.InputType
import android.text.method.PasswordTransformationMethod
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.view.Window
import android.view.WindowManager
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.TextView
import android.widget.Toast
import androidx.core.content.ContextCompat

object ImportProfileDialog {

    fun show(
        ctx: Context,
        currentLink: String,
        onSave: (String) -> Unit
    ) {
        val dialog = Dialog(ctx)
        dialog.requestWindowFeature(Window.FEATURE_NO_TITLE)
        dialog.window?.setBackgroundDrawable(ColorDrawable(Color.TRANSPARENT))
        dialog.setCancelable(true)
        dialog.setCanceledOnTouchOutside(true)

        val root = LinearLayout(ctx).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(20), dp(20), dp(20), dp(20))
            val bg = GradientDrawable().apply {
                setColor(Color.parseColor("#181A1D"))
                setCornerRadius(dp(16).toFloat())
                setStroke(dp(1), Color.parseColor("#2E3238"))
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.JELLY_BEAN) {
                background = bg
            } else {
                @Suppress("DEPRECATION")
                setBackgroundDrawable(bg)
            }
            layoutParams = ViewGroup.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
        }

        val headerRow = LinearLayout(ctx).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
        }

        val title = TextView(ctx).apply {
            text = "Импорт ключа / профиля"
            textSize = 16f
            setTextColor(Color.parseColor("#EFEFF1"))
            typeface = android.graphics.Typeface.DEFAULT_BOLD
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
        }

        val closeBtn = TextView(ctx).apply {
            text = "✕"
            textSize = 20f
            setTextColor(Color.parseColor("#9EA3AD"))
            setPadding(dp(8), dp(4), dp(8), dp(4))
            gravity = Gravity.CENTER
            isClickable = true
            isFocusable = true
            setOnClickListener { dialog.dismiss() }
            setOnLongClickListener { true }
            background = createRippleBg(Color.parseColor("#2A2E34"))
        }

        headerRow.addView(title)
        headerRow.addView(closeBtn)
        root.addView(headerRow)

        val subtitle = TextView(ctx).apply {
            text = "Вставьте ссылку zguard://... из панели сервера"
            textSize = 12f
            setTextColor(Color.parseColor("#9EA3AD"))
            setPadding(0, dp(8), 0, dp(12))
        }
        root.addView(subtitle)

        val input = EditText(ctx).apply {
            setBackground(createInputBg())
            setPadding(dp(12), dp(10), dp(12), dp(10))
            setTextColor(Color.parseColor("#EFEFF1"))
            hint = "zguard://..."
            setHintTextColor(Color.parseColor("#6E737D"))
            textSize = 12.5f
            typeface = android.graphics.Typeface.MONOSPACE
            gravity = Gravity.START or Gravity.TOP
            minLines = 3
            maxLines = 5
            setSingleLine(false)
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
            if (currentLink.isNotBlank()) {
                setText(currentLink.trim())
                setSelection(length())
            }
            layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
        }
        root.addView(input)

        val pasteBtn = Button(ctx).apply {
            text = "Вставить из буфера"
            textSize = 13f
            setTextColor(Color.parseColor("#EFEFF1"))
            setAllCaps(false)
            setPadding(dp(16), dp(10), dp(16), dp(10))
            gravity = Gravity.CENTER
            layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
                setMargins(0, dp(12), 0, 0)
            }
            background = createButtonBg(Color.parseColor("#212428"), Color.parseColor("#343942"))
            isFocusable = true
            isClickable = true
            setOnClickListener {
                val clipboard = ctx.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                val text = clipboard.primaryClip?.getItemAt(0)?.coerceToText(ctx)?.toString()?.trim().orEmpty()
                if (text.isNotBlank()) {
                    input.setText(text)
                    input.setSelection(input.length())
                    Toast.makeText(ctx, "Вставлено из буфера", Toast.LENGTH_SHORT).show()
                } else {
                    Toast.makeText(ctx, "Буфер обмена пуст", Toast.LENGTH_SHORT).show()
                }
            }
        }
        root.addView(pasteBtn)

        val btnRow = LinearLayout(ctx).apply {
            orientation = LinearLayout.HORIZONTAL
            layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
                setMargins(0, dp(16), 0, 0)
            }
        }

        val cancelBtn = Button(ctx).apply {
            text = "Отмена"
            textSize = 13f
            setTextColor(Color.parseColor("#EFEFF1"))
            setAllCaps(false)
            setPadding(dp(16), dp(10), dp(16), dp(10))
            gravity = Gravity.CENTER
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
                setMargins(0, 0, dp(5), 0)
            }
            background = createButtonBg(Color.parseColor("#212428"), Color.parseColor("#343942"))
            isFocusable = true
            isClickable = true
            setOnClickListener { dialog.dismiss() }
        }

        val saveBtn = Button(ctx).apply {
            text = "Сохранить"
            textSize = 13f
            setTextColor(Color.parseColor("#09110D"))
            setAllCaps(false)
            setPadding(dp(16), dp(10), dp(16), dp(10))
            gravity = Gravity.CENTER
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
                setMargins(dp(5), 0, 0, 0)
            }
            background = createButtonBg(Color.parseColor("#10E07A"), Color.parseColor("#0BC469"))
            isFocusable = true
            isClickable = true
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
    }

    private fun dp(value: Int): Int = (value * android.util.DisplayMetrics().density).toInt()

    private fun createInputBg(): GradientDrawable = GradientDrawable().apply {
        setColor(Color.parseColor("#0F1012"))
        setCornerRadius(dp(10).toFloat())
        setStroke(dp(1), Color.parseColor("#2A2E34"))
    }

    private fun createButtonBg(normal: Int, pressed: Int): GradientDrawable = GradientDrawable().apply {
        setColor(normal)
        setCornerRadius(dp(10).toFloat())
        setStroke(dp(1), Color.parseColor("#343942"))
    }

    private fun createRippleBg(color: Int): GradientDrawable = GradientDrawable().apply {
        setColor(color)
        setCornerRadius(dp(8).toFloat())
    }
}