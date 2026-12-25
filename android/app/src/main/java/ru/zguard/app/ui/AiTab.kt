package ru.zguard.app

import android.content.res.ColorStateList
import android.graphics.Color
import android.graphics.Typeface
import android.text.Editable
import android.text.InputType
import android.text.TextUtils
import android.text.TextWatcher
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.widget.CheckBox
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import androidx.appcompat.app.AlertDialog
import org.json.JSONObject

/**
 * Monochrome 2-tab AI Agent bottom sheet: Helper | Provider.
 * Preserves full AtomicLong `aiRefreshSeq` + `aiSaveExec` race safety.
 */
internal fun MainActivity.buildAiTab(): LinearLayout {
    val wrap = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }

    // === Sub-tab 0: Помощник ===
    val helperScroll = ScrollView(this)
    val helperCol = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        setPadding(dp(18), dp(12), dp(18), dp(26))
    }
    helperScroll.addView(helperCol)

    val tailCard = cardLayout()
    tailCard.addView(sectionTitle("ХВОСТЫ СЕРВИСОВ"), lpMatch(0, 6))
    tailCard.addView(TextView(this).apply {
        text = "Подбор нужных поддоменов с жёстким фильтром корневых CDN."
        textSize = sp(11f)
        setTextColor(ZColors.T2)
    }, lpMatch(0, 8))

    aiCardActions = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
    aiInputTailQuery = darkInput("Spotify, Discord, ChatGPT…")
    aiCardActions.addView(aiInputTailQuery, lpMatch(0, 8))
    aiBtnResolveTail = actionButton("Подобрать домены", true) { resolveTailWithAi() }
    aiCardActions.addView(aiBtnResolveTail)
    tailCard.addView(aiCardActions)
    helperCol.addView(tailCard, lpMatch(0, 10))

    val docCard = cardLayout()
    docCard.addView(sectionTitle("ИИ-ДОКТОР СЕТИ"), lpMatch(0, 6))
    docCard.addView(TextView(this).apply {
        text = "Анализ состояния туннеля, Fake-IP, пинга и последних логов (без ключей и секретов)."
        textSize = sp(11f)
        setTextColor(ZColors.T2)
    }, lpMatch(0, 8))
    aiBtnDiagnose = actionButton("Проверить сеть с ИИ", false) { diagnoseNetworkWithAi() }
    docCard.addView(aiBtnDiagnose)
    helperCol.addView(docCard, lpMatch(0, 10))

    helperCol.addView(
        sheetNote("Ключи, провайдер и системные промпты настраиваются во вкладке «Провайдер» или синхронизируются с панели VPS."),
        lpMatch(0, 4)
    )

    // === Sub-tab 1: Провайдер ===
    val provScroll = ScrollView(this)
    val col = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        setPadding(dp(18), dp(12), dp(18), dp(26))
    }
    provScroll.addView(col)

    val togglesCard = cardLayout()
    aiSwitchEnabled = CheckBox(this).apply {
        text = "Включить ИИ-агент"
        textSize = sp(12.5f)
        typeface = Typeface.DEFAULT_BOLD
        setTextColor(ZColors.T1)
        buttonTintList = ColorStateList.valueOf(ZColors.T1)
        setOnCheckedChangeListener { _, checked -> onAiEnabledChanged(checked) }
        makeDpadFocusable(this)
    }
    togglesCard.addView(aiSwitchEnabled)

    aiSwitchCloudSync = CheckBox(this).apply {
        text = "Брать настройки ИИ с панели VPS (CloudSync)"
        textSize = sp(11.8f)
        setTextColor(ZColors.T2)
        buttonTintList = ColorStateList.valueOf(ZColors.T1)
        setOnCheckedChangeListener { _, checked ->
            if (aiUiUpdating) return@setOnCheckedChangeListener
            if (checked) {
                aiRefreshSeq.incrementAndGet()
                aiHasUnsavedEdits = false
                aiKeyWasEdited = false
                val cfg = prefs.getAIConfig().copy(useCloudSync = true)
                prefs.saveAIConfig(cfg)
                refreshAiTab()
            } else {
                val cfg = persistAiInputsFromUi(syncNative = false, disableCloudSync = true)
                aiHasUnsavedEdits = false
                aiKeyWasEdited = false
                prefs.saveAIConfig(cfg)
                saveAiConfigAsync(cfg)
            }
        }
        makeDpadFocusable(this)
    }
    togglesCard.addView(aiSwitchCloudSync, lpMatch(2, 0))
    col.addView(togglesCard, lpMatch(0, 10))

    // Provider chips (3 rows: 3 + 3 + 2 — prevents mid-word wrapping on narrow phones!)
    val providerCard = cardLayout()
    providerCard.addView(sectionTitle("ПРОВАЙДЕР"), lpMatch(0, 7))
    val providers = listOf(
        "openrouter" to "OpenRouter",
        "gemini" to "Gemini",
        "nvidia" to "NVIDIA",
        "openai" to "OpenAI",
        "groq" to "Groq",
        "deepseek" to "DeepSeek",
        "anthropic" to "Anthropic",
        "custom" to "Custom"
    )
    aiProviderChips = mutableListOf()
    val providerGrid = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
    val rows = listOf(providers.subList(0, 3), providers.subList(3, 6), providers.subList(6, 8))
    rows.forEachIndexed { rIdx, chunk ->
        val row = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        chunk.forEachIndexed { cIdx, (key, label) ->
            val b = TextView(this).apply {
                id = View.generateViewId()
                text = label
                textSize = sp(11.2f)
                maxLines = 1
                isSingleLine = true
                ellipsize = TextUtils.TruncateAt.END
                gravity = Gravity.CENTER
                setPadding(dp(8), dp(7), dp(8), dp(7))
                isClickable = true
                setOnClickListener { onAiProviderSelected(key) }
                makeDpadFocusable(this)
                attachPressFeedback(this)
            }
            aiProviderChips += b
            row.addView(b, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
                if (cIdx > 0) leftMargin = dp(5)
            })
        }
        providerGrid.addView(row, lpMatch(if (rIdx > 0) 5 else 0, 0))
    }
    providerCard.addView(providerGrid, lpMatch(0, 10))

    // API Key with crisp eye icon toggle
    providerCard.addView(TextView(this).apply {
        text = "API Key"
        textSize = sp(11.2f)
        setTextColor(ZColors.T2)
    }, lpMatch(0, 4))
    val keyRow = LinearLayout(this).apply {
        orientation = LinearLayout.HORIZONTAL
        gravity = Gravity.CENTER_VERTICAL
    }
    aiInputApiKey = darkInput("sk-… или OR-…", 1, true).apply {
        inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
        layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
    }
    keyRow.addView(aiInputApiKey)
    var isKeyVisible = false
    val toggleKey = ImageView(this).apply {
        setImageResource(R.drawable.ic_eye)
        imageTintList = ColorStateList.valueOf(ZColors.T2)
        layoutParams = LinearLayout.LayoutParams(dp(42), dp(42)).apply { leftMargin = dp(6) }
        setPadding(dp(10), dp(10), dp(10), dp(10))
        background = boxBg(Color.WHITE, ZColors.INPUT_BORDER, 1, 12)
        isClickable = true
        contentDescription = "Показать или скрыть API-ключ"
        setOnClickListener {
            isKeyVisible = !isKeyVisible
            aiInputApiKey.inputType = if (isKeyVisible)
                InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD
            else
                InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
            aiInputApiKey.setSelection(aiInputApiKey.length())
            setImageResource(if (isKeyVisible) R.drawable.ic_eye_off else R.drawable.ic_eye)
            imageTintList = ColorStateList.valueOf(if (isKeyVisible) ZColors.T1 else ZColors.T2)
        }
        makeDpadFocusable(this)
        attachPressFeedback(this)
    }
    keyRow.addView(toggleKey)
    providerCard.addView(keyRow, lpMatch(0, 8))

    // Base URL (full-width so URLs aren't clipped!)
    providerCard.addView(TextView(this).apply {
        text = "Base URL"
        textSize = sp(11.2f)
        setTextColor(ZColors.T2)
    }, lpMatch(0, 4))
    aiInputBaseUrl = darkInput("https://openrouter.ai/api/v1", 1, true)
    providerCard.addView(aiInputBaseUrl, lpMatch(0, 8))

    // Model + Fetch Models
    providerCard.addView(TextView(this).apply {
        text = "Модель"
        textSize = sp(11.2f)
        setTextColor(ZColors.T2)
    }, lpMatch(0, 4))
    val modelRow = LinearLayout(this).apply {
        orientation = LinearLayout.HORIZONTAL
        gravity = Gravity.CENTER_VERTICAL
    }
    aiInputModel = darkInput("anthropic/claude-3.5-sonnet", 1, true).apply {
        layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
    }
    aiBtnFetchModels = actionButton("Список", false) { fetchAiModels() }
    aiBtnFetchModels.setPadding(dp(12), dp(10), dp(12), dp(10))
    modelRow.addView(aiInputModel)
    modelRow.addView(aiBtnFetchModels, LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { leftMargin = dp(6) })
    providerCard.addView(modelRow, lpMatch(0, 10))

    val aiBtnRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
    aiBtnTestAi = actionButton("Проверить ИИ", false) { testAiConnection() }
    aiBtnSaveConfig = actionButton("Сохранить", true) {
        val cfg = persistAiInputsFromUi(syncNative = false, disableCloudSync = true)
        aiHasUnsavedEdits = false
        aiKeyWasEdited = false
        aiBtnSaveConfig.isEnabled = false
        saveAiConfigAsync(cfg) { ok, _ ->
            if (!isUiAlive()) return@saveAiConfigAsync
            aiBtnSaveConfig.isEnabled = true
            if (ok) toast("Настройки ИИ сохранены")
            else toast("Ошибка сохранения настроек ИИ")
        }
    }
    aiBtnRow.addView(aiBtnTestAi, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply { rightMargin = dp(5) })
    aiBtnRow.addView(aiBtnSaveConfig, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply { leftMargin = dp(5) })
    linkHorizontalFocus(aiBtnTestAi, aiBtnSaveConfig)
    providerCard.addView(aiBtnRow)

    val markDirtyWatcher = object : TextWatcher {
        override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
        override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {}
        override fun afterTextChanged(s: Editable?) {
            if (!aiUiUpdating) aiHasUnsavedEdits = true
        }
    }
    val keyDirtyWatcher = object : TextWatcher {
        override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
        override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {}
        override fun afterTextChanged(s: Editable?) {
            if (!aiUiUpdating) {
                aiHasUnsavedEdits = true
                aiKeyWasEdited = true
            }
        }
    }
    val saveOnBlur = View.OnFocusChangeListener { _, hasFocus ->
        if (!hasFocus && !aiUiUpdating && aiHasUnsavedEdits) {
            val cfg = persistAiInputsFromUi(syncNative = false, disableCloudSync = true)
            aiHasUnsavedEdits = false
            aiKeyWasEdited = false
            saveAiConfigAsync(cfg)
        }
    }
    aiInputApiKey.addTextChangedListener(keyDirtyWatcher)
    aiInputApiKey.onFocusChangeListener = saveOnBlur
    listOf(aiInputBaseUrl, aiInputModel).forEach { et ->
        et.addTextChangedListener(markDirtyWatcher)
        et.onFocusChangeListener = saveOnBlur
    }
    col.addView(providerCard, lpMatch(0, 10))

    // Prompts card
    val promptCard = cardLayout()
    val promptHead = LinearLayout(this).apply {
        orientation = LinearLayout.HORIZONTAL
        gravity = Gravity.CENTER_VERTICAL
    }
    promptHead.addView(sectionTitle("СИСТЕМНЫЕ ПРОМПТЫ").apply {
        layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
    })
    aiBtnResetPrompt = smallPill("Сброс", false) { resetAiPrompt() }
    promptHead.addView(aiBtnResetPrompt)
    promptCard.addView(promptHead, lpMatch(0, 7))

    val promptSelWrap = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
    aiPromptSelector = mutableListOf()
    listOf("Хвосты", "DPI", "Маршруты", "Доктор").forEachIndexed { idx, label ->
        val b = TextView(this).apply {
            id = View.generateViewId()
            text = label
            textSize = sp(10.6f)
            maxLines = 1
            ellipsize = TextUtils.TruncateAt.END
            gravity = Gravity.CENTER
            setPadding(dp(4), dp(7), dp(4), dp(7))
            isClickable = true
            setOnClickListener { onAiPromptTypeSelected(idx) }
            makeDpadFocusable(this)
        }
        aiPromptSelector += b
        promptSelWrap.addView(b, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
            if (idx > 0) leftMargin = dp(4)
        })
    }
    promptCard.addView(promptSelWrap, lpMatch(0, 8))
    linkHorizontalFocus(*aiPromptSelector.toTypedArray())

    aiInputPrompt = darkInput("Промпт…", 5, true).apply {
        gravity = Gravity.TOP or Gravity.START
        addTextChangedListener(markDirtyWatcher)
        onFocusChangeListener = saveOnBlur
    }
    promptCard.addView(aiInputPrompt, lpMatch(0, 8))

    aiBtnSavePrompt = actionButton("Сохранить промпт", true) { saveAiPrompt() }
    promptCard.addView(aiBtnSavePrompt)
    col.addView(promptCard)

    aiSubPages = mapOf(
        "helper" to helperScroll,
        "settings" to provScroll
    )
    aiSubPages.values.forEach { v ->
        v.visibility = View.GONE
        wrap.addView(v, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT))
    }
    showAiSubTab("helper", animate = false)
    return wrap
}

private val aiTabOrder = listOf("helper", "settings")

internal fun MainActivity.showAiSubTab(tab: String, animate: Boolean = true) {
    if (!isAiSubPagesReady()) return
    switchSubTabAnimated(aiSubPages, aiTabOrder, tab, animate)
}

// ===== AI Tab Helpers (race-safe with AtomicLong aiRefreshSeq + aiSaveExec) =====

private fun MainActivity.updateApiKeyHint(cfg: AIConfig) {
    aiInputApiKey.hint = if (cfg.hasApiKey && cfg.apiKey.isBlank()) {
        val masked = cfg.apiKeyMasked.ifBlank { "****" }
        "Ключ сохранён ($masked) — введите для замены"
    } else {
        "sk-… или OR-…"
    }
}

private fun MainActivity.saveAiConfigToNative(cfg: AIConfig): Pair<Boolean, AIConfig> {
    return try {
        val raw = ZGuardNative.aiSaveConfig(filesDir.absolutePath, cfg.toJson().toString()).orEmpty()
        val res = JSONObject(raw)
        if (res.optBoolean("ok", false)) {
            val hasKey = res.optBoolean("hasApiKey", cfg.hasApiKey || cfg.apiKey.isNotBlank())
            val masked = res.optString("apiKeyMasked", cfg.apiKeyMasked)
            val updated = cfg.copy(
                hasApiKey = hasKey,
                apiKeyMasked = if (hasKey) masked else "",
                clearApiKey = false
            )
            true to updated
        } else {
            false to cfg
        }
    } catch (_: Throwable) {
        false to cfg
    }
}

private fun MainActivity.saveAiConfigAsync(
    cfg: AIConfig,
    onDone: ((Boolean, AIConfig) -> Unit)? = null
) {
    val seq = aiRefreshSeq.incrementAndGet()
    runAiSaveBg {
        val (ok, updated) = saveAiConfigToNative(cfg)
        runOnUiThread {
            if (ok && seq == aiRefreshSeq.get()) {
                prefs.saveAIConfig(updated)
                if (isUiAlive()) updateApiKeyHint(updated)
            }
            if (!isUiAlive()) return@runOnUiThread
            onDone?.invoke(ok, updated)
        }
    }
}

private fun MainActivity.loadAiConfigForUi(): AIConfig {
    val local = prefs.getAIConfig()
    if (!local.useCloudSync) return local
    val nativeObj = try {
        JSONObject(ZGuardNative.aiGetConfig(filesDir.absolutePath).orEmpty())
    } catch (_: Throwable) {
        null
    } ?: return local
    if (!nativeObj.optBoolean("exists", false)) return local
    val fromDisk = AIConfig.fromJson(nativeObj)
    val sameTarget = fromDisk.provider.equals(local.provider, ignoreCase = true) &&
        fromDisk.baseUrl.trimEnd('/').equals(local.baseUrl.trimEnd('/'), ignoreCase = true)
    return fromDisk.copy(
        useCloudSync = true,
        apiKey = if (fromDisk.hasApiKey) "" else if (sameTarget) local.apiKey else "",
        hasApiKey = fromDisk.hasApiKey || (sameTarget && local.apiKey.isNotBlank())
    )
}

private fun MainActivity.buildAiRequestConfigJson(cfg: AIConfig): String =
    cfg.toJson().apply {
        put("dataDir", filesDir.absolutePath)
    }.toString()

internal fun MainActivity.refreshAiTab() {
    if (aiHasUnsavedEdits) return
    val seq = aiRefreshSeq.incrementAndGet()
    runAiSaveBg {
        val cfg = loadAiConfigForUi()
        runOnUiThread {
            if (!isUiAlive() || seq != aiRefreshSeq.get() || aiHasUnsavedEdits) return@runOnUiThread
            if (cfg.useCloudSync) {
                prefs.saveAIConfig(cfg)
            }
            aiUiUpdating = true
            try {
                aiSwitchEnabled.isChecked = cfg.enabled
                aiSwitchCloudSync.isChecked = cfg.useCloudSync
                aiInputApiKey.setText(cfg.apiKey)
                updateApiKeyHint(cfg)
                aiInputBaseUrl.setText(cfg.baseUrl)
                aiInputModel.setText(cfg.model)
                updateAiProviderChips(cfg.provider)
                updateAiPromptSelector()
                loadAiPrompt(cfg)
            } finally {
                aiUiUpdating = false
            }
        }
    }
}

internal fun MainActivity.updateAiProviderChips(selected: String) {
    val providers = listOf("openrouter", "gemini", "nvidia", "openai", "groq", "deepseek", "anthropic", "custom")
    aiProviderChips.forEachIndexed { idx, b ->
        val on = providers.getOrNull(idx) == selected
        b.background = boxBg(
            if (on) ZColors.T1 else Color.WHITE,
            if (on) ZColors.T1 else ZColors.BORDER_STRONG,
            1,
            999
        )
        b.setTextColor(if (on) Color.WHITE else Color.parseColor("#333333"))
        b.typeface = if (on) Typeface.DEFAULT_BOLD else Typeface.DEFAULT
    }
}

internal fun MainActivity.onAiProviderSelected(key: String) {
    val baseUrls = mapOf(
        "openrouter" to "https://openrouter.ai/api/v1",
        "gemini" to "https://generativelanguage.googleapis.com/v1beta",
        "nvidia" to "https://integrate.api.nvidia.com/v1",
        "openai" to "https://api.openai.com/v1",
        "groq" to "https://api.groq.com/openai/v1",
        "deepseek" to "https://api.deepseek.com/v1",
        "anthropic" to "https://api.anthropic.com/v1",
        "custom" to ""
    )
    val defaultModels = mapOf(
        "openrouter" to "anthropic/claude-3.5-sonnet",
        "gemini" to "gemini-2.5-flash",
        "nvidia" to "meta/llama-3.3-70b-instruct",
        "openai" to "gpt-4o-mini",
        "groq" to "llama-3.3-70b-versatile",
        "deepseek" to "deepseek-chat",
        "anthropic" to "claude-3-5-sonnet-latest",
        "custom" to ""
    )
    aiRefreshSeq.incrementAndGet()
    val prev = prefs.getAIConfig()
    val enteredPrevKey = aiInputApiKey.text.toString().trim()
    if (enteredPrevKey.isNotEmpty()) {
        prefs.saveProviderAiKey(prev.provider, enteredPrevKey)
    }
    val nextKey = prefs.getProviderAiKey(key)
    val nextUrl = baseUrls[key] ?: ""
    val nextModel = defaultModels[key].orEmpty().ifBlank { aiInputModel.text.toString().trim() }
    aiUiUpdating = true
    try {
        aiSwitchCloudSync.isChecked = false
        aiInputApiKey.setText(nextKey)
        aiInputBaseUrl.setText(nextUrl)
        aiInputModel.setText(nextModel)
    } finally {
        aiUiUpdating = false
    }
    val cfg = prev.copy(
        useCloudSync = false,
        provider = key,
        apiKey = nextKey,
        hasApiKey = nextKey.isNotBlank(),
        apiKeyMasked = "",
        baseUrl = nextUrl,
        model = nextModel,
        clearApiKey = false
    )
    aiHasUnsavedEdits = false
    aiKeyWasEdited = false
    prefs.saveAIConfig(cfg)
    updateApiKeyHint(cfg)
    if (!prev.useCloudSync || nextKey.isNotBlank()) {
        saveAiConfigAsync(cfg)
    }
    updateAiProviderChips(key)
}

internal fun MainActivity.persistAiInputsFromUi(
    syncNative: Boolean = true,
    disableCloudSync: Boolean = false
): AIConfig {
    aiRefreshSeq.incrementAndGet()
    val prev = prefs.getAIConfig()
    val editedPrompt = aiInputPrompt.text.toString()
    val enteredKey = aiInputApiKey.text.toString().trim()
    val clearedKey = aiKeyWasEdited && enteredKey.isEmpty() && prev.hasApiKey
    val nextCloudSync = if (disableCloudSync) false else aiSwitchCloudSync.isChecked
    if (disableCloudSync && aiSwitchCloudSync.isChecked) {
        val oldFlag = aiUiUpdating
        aiUiUpdating = true
        try {
            aiSwitchCloudSync.isChecked = false
        } finally {
            aiUiUpdating = oldFlag
        }
    }
    if (clearedKey) {
        prefs.saveProviderAiKey(prev.provider, "")
    }
    val updated = prev.copy(
        enabled = aiSwitchEnabled.isChecked,
        useCloudSync = nextCloudSync,
        apiKey = enteredKey,
        hasApiKey = if (enteredKey.isNotEmpty()) true else if (clearedKey) false else prev.hasApiKey,
        apiKeyMasked = if (enteredKey.isNotEmpty() || clearedKey) "" else prev.apiKeyMasked,
        baseUrl = aiInputBaseUrl.text.toString().trim(),
        model = aiInputModel.text.toString().trim(),
        systemPromptTails = if (aiCurrentPromptType == 0) editedPrompt else prev.systemPromptTails,
        systemPromptDpi = if (aiCurrentPromptType == 1) editedPrompt else prev.systemPromptDpi,
        systemPromptRoutes = if (aiCurrentPromptType == 2) editedPrompt else prev.systemPromptRoutes,
        systemPromptDoctor = if (aiCurrentPromptType == 3) editedPrompt else prev.systemPromptDoctor,
        clearApiKey = clearedKey
    )
    prefs.saveAIConfig(updated)
    if (syncNative) saveAiConfigAsync(updated)
    return updated
}

internal fun MainActivity.onAiEnabledChanged(enabled: Boolean) {
    if (aiUiUpdating) return
    val cfg = persistAiInputsFromUi(syncNative = false, disableCloudSync = true).copy(enabled = enabled)
    aiHasUnsavedEdits = false
    aiKeyWasEdited = false
    prefs.saveAIConfig(cfg)
    saveAiConfigAsync(cfg)
}

internal fun MainActivity.updateAiPromptSelector() {
    aiPromptSelector.forEachIndexed { idx, b ->
        val on = idx == aiCurrentPromptType
        b.background = boxBg(
            if (on) ZColors.T1 else Color.WHITE,
            if (on) ZColors.T1 else ZColors.BORDER_STRONG,
            1,
            999
        )
        b.setTextColor(if (on) Color.WHITE else Color.parseColor("#333333"))
        b.typeface = if (on) Typeface.DEFAULT_BOLD else Typeface.DEFAULT
    }
}

internal fun MainActivity.onAiPromptTypeSelected(idx: Int) {
    saveCurrentPrompt()
    aiCurrentPromptType = idx
    updateAiPromptSelector()
    loadAiPrompt(prefs.getAIConfig())
}

internal fun MainActivity.loadAiPrompt(cfg: AIConfig) {
    val prompt = when (aiCurrentPromptType) {
        0 -> cfg.systemPromptTails
        1 -> cfg.systemPromptDpi
        2 -> cfg.systemPromptRoutes
        3 -> cfg.systemPromptDoctor
        else -> ""
    }
    aiInputPrompt.setText(prompt)
}

internal fun MainActivity.saveCurrentPrompt() {
    val prompt = aiInputPrompt.text.toString()
    val cfg = prefs.getAIConfig()
    val updated = when (aiCurrentPromptType) {
        0 -> cfg.copy(useCloudSync = false, systemPromptTails = prompt)
        1 -> cfg.copy(useCloudSync = false, systemPromptDpi = prompt)
        2 -> cfg.copy(useCloudSync = false, systemPromptRoutes = prompt)
        3 -> cfg.copy(useCloudSync = false, systemPromptDoctor = prompt)
        else -> cfg.copy(useCloudSync = false)
    }
    if (aiSwitchCloudSync.isChecked) {
        val oldFlag = aiUiUpdating
        aiUiUpdating = true
        try {
            aiSwitchCloudSync.isChecked = false
        } finally {
            aiUiUpdating = oldFlag
        }
    }
    prefs.saveAIConfig(updated)
    saveAiConfigAsync(updated)
}

internal fun MainActivity.saveAiPrompt() {
    aiHasUnsavedEdits = false
    saveCurrentPrompt()
    toast("Промт сохранён")
}

internal fun MainActivity.resetAiPrompt() {
    aiHasUnsavedEdits = false
    val prompt = when (aiCurrentPromptType) {
        0 -> AIConfig.DEFAULT_TAILS_PROMPT
        1 -> AIConfig.DEFAULT_DPI_PROMPT
        2 -> AIConfig.DEFAULT_ROUTES_PROMPT
        3 -> AIConfig.DEFAULT_DOCTOR_PROMPT
        else -> ""
    }
    aiInputPrompt.setText(prompt)
    val cfg = prefs.getAIConfig()
    val updated = when (aiCurrentPromptType) {
        0 -> cfg.copy(useCloudSync = false, systemPromptTails = prompt)
        1 -> cfg.copy(useCloudSync = false, systemPromptDpi = prompt)
        2 -> cfg.copy(useCloudSync = false, systemPromptRoutes = prompt)
        3 -> cfg.copy(useCloudSync = false, systemPromptDoctor = prompt)
        else -> cfg.copy(useCloudSync = false)
    }
    if (aiSwitchCloudSync.isChecked) {
        val oldFlag = aiUiUpdating
        aiUiUpdating = true
        try {
            aiSwitchCloudSync.isChecked = false
        } finally {
            aiUiUpdating = oldFlag
        }
    }
    prefs.saveAIConfig(updated)
    saveAiConfigAsync(updated)
    toast("Промт сброшен к умолчанию")
}

internal fun MainActivity.resolveTailWithAi() {
    val query = aiInputTailQuery.text.toString().trim()
    if (query.isBlank()) {
        toast("Введите название сервиса (Spotify, Discord…)")
        return
    }
    aiBtnResolveTail.text = "Подбор…"
    aiBtnResolveTail.isEnabled = false
    val saved = persistAiInputsFromUi(syncNative = true)
    aiHasUnsavedEdits = false
    aiKeyWasEdited = false
    val cfgJson = buildAiRequestConfigJson(saved)
    runNetBg {
        try {
            val resRaw = ZGuardNative.aiResolveTail(cfgJson, query, filesDir.absolutePath).orEmpty()
            val res = JSONObject(resRaw)
            runOnUiThread {
                if (!isUiAlive()) return@runOnUiThread
                aiBtnResolveTail.text = "Подобрать домены"
                aiBtnResolveTail.isEnabled = true
                if (res.optBoolean("ok", false)) {
                    val domains = res.optJSONArray("domains")?.let { arr ->
                        (0 until arr.length()).mapNotNull { arr.optString(it).takeIf { s -> s.isNotBlank() } }
                    } ?: emptyList()
                    val action = res.optString("action", "vpn").lowercase()
                    showTailResultDialog(domains, action)
                } else {
                    toast(res.optString("error", "Ошибка ИИ"))
                }
            }
        } catch (_: UnsatisfiedLinkError) {
            runOnUiThread {
                if (!isUiAlive()) return@runOnUiThread
                aiBtnResolveTail.text = "Подобрать домены"
                aiBtnResolveTail.isEnabled = true
                toast("Функция требует обновления нативной библиотеки")
            }
        } catch (e: Exception) {
            runOnUiThread {
                if (!isUiAlive()) return@runOnUiThread
                aiBtnResolveTail.text = "Подобрать домены"
                aiBtnResolveTail.isEnabled = true
                toast("Ошибка: ${e.message}")
            }
        }
    }
}

internal fun MainActivity.showTailResultDialog(domains: List<String>, action: String) {
    if (!isUiAlive()) return
    val normalizedAction = action.trim().lowercase()
    val isJunk = normalizedAction == "junk"
    val actionLabel = when (normalizedAction) {
        "direct" -> "ПРЯМОЙ"
        "junk" -> "ИГНОРИРОВАТЬ (CDN/МУСОР)"
        else -> "VPN"
    }
    val actionColor = when (normalizedAction) {
        "direct" -> ZColors.WARN
        "junk" -> ZColors.T3
        else -> ZColors.T1
    }
    val content = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        setPadding(dp(18), dp(8), dp(18), dp(6))
        setBackgroundColor(Color.WHITE)
    }
    content.addView(TextView(this).apply {
        text = "Найдено доменов: ${domains.size} · Действие: $actionLabel"
        textSize = 12f
        typeface = Typeface.DEFAULT_BOLD
        setTextColor(actionColor)
        setPadding(0, 0, 0, dp(8))
    })
    if (domains.isEmpty()) {
        content.addView(TextView(this).apply {
            text = if (isJunk) {
                "Сервис классифицирован как CDN/мусор — добавлять домены в списки не нужно."
            } else {
                "ИИ не нашёл подходящих доменов."
            }
            textSize = 12f
            setTextColor(ZColors.T2)
        })
    } else {
        val scroll = ScrollView(this)
        val list = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        scroll.addView(list)
        domains.forEach { dom ->
            list.addView(TextView(this).apply {
                text = dom
                textSize = 11.8f
                typeface = Typeface.MONOSPACE
                setTextColor(ZColors.T1)
                setPadding(dp(8), dp(4), dp(8), dp(4))
            })
        }
        content.addView(scroll, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, dp(260)
        ))
    }
    val dlg = AlertDialog.Builder(this, androidx.appcompat.R.style.Theme_AppCompat_Light_Dialog_Alert)
        .setTitle("Хвосты для $actionLabel")
        .setView(content)
    if (!isJunk) {
        dlg.setPositiveButton("Применить") { _, _ ->
            if (domains.isEmpty()) {
                toast("Нет доменов для добавления")
                return@setPositiveButton
            }
            val isDirect = normalizedAction == "direct"
            val existingText = if (isDirect) prefs.customDirectDomains else prefs.customVpnDomains
            val existingLines = existingText.lines().map { it.trim() }.filter { it.isNotEmpty() }.toMutableList()
            val existingSet = existingLines.map { it.lowercase() }.toHashSet()
            var added = 0
            domains.map { it.trim().lowercase() }.filter { it.isNotEmpty() }.forEach { dom ->
                if (existingSet.add(dom)) {
                    existingLines += dom
                    added++
                }
            }
            val updatedText = existingLines.joinToString("\n")
            if (isDirect) {
                prefs.customDirectDomains = updatedText
                setCustomDomainText(true, updatedText)
            } else {
                prefs.customVpnDomains = updatedText
                setCustomDomainText(false, updatedText)
            }
            applyRestartIfRunning("Добавлено доменов ($actionLabel): $added")
        }
        dlg.setNegativeButton("Отмена") { _, _ -> }
    } else {
        dlg.setNegativeButton("Закрыть") { _, _ -> }
    }
    trackDialog(dlg.create()).show()
}

internal fun MainActivity.diagnoseNetworkWithAi() {
    aiBtnDiagnose.text = "Диагностика…"
    aiBtnDiagnose.isEnabled = false
    val saved = persistAiInputsFromUi(syncNative = true)
    aiHasUnsavedEdits = false
    aiKeyWasEdited = false
    val cfgJson = buildAiRequestConfigJson(saved)
    runNetBg {
        try {
            val diag = JSONObject().apply {
                put("state", TunnelState.state)
                put("pingMs", TunnelState.pingMs)
                put("rxBytes", TunnelState.rxBytes)
                put("txBytes", TunnelState.txBytes)
                put("rxSpeedBps", TunnelState.rxSpeedBps)
                put("txSpeedBps", TunnelState.txSpeedBps)
                put("fakeIpCount", TunnelState.fakeIpCount)
                put("vpnDomains", TunnelState.vpnDomains)
                put("directDomains", TunnelState.directDomains)
                put("autoDomains", TunnelState.autoDomains)
                put("transport", TunnelState.effectiveTransport.ifBlank { prefs.transportOverride.ifBlank { "icmp_cgnat" } })
                put("routingMode", prefs.routingMode)
                put("logs", TunnelState.logs.takeLast(2000))
            }.toString()
            val resRaw = ZGuardNative.aiDiagnose(cfgJson, diag).orEmpty()
            val res = JSONObject(resRaw)
            runOnUiThread {
                if (!isUiAlive()) return@runOnUiThread
                aiBtnDiagnose.text = "Проверить сеть с ИИ"
                aiBtnDiagnose.isEnabled = true
                if (res.optBoolean("ok", false)) {
                    showDiagnoseDialog(res)
                } else {
                    toast(res.optString("error", "Ошибка ИИ"))
                }
            }
        } catch (_: UnsatisfiedLinkError) {
            runOnUiThread {
                if (!isUiAlive()) return@runOnUiThread
                aiBtnDiagnose.text = "Проверить сеть с ИИ"
                aiBtnDiagnose.isEnabled = true
                toast("Функция требует обновления нативной библиотеки")
            }
        } catch (e: Exception) {
            runOnUiThread {
                if (!isUiAlive()) return@runOnUiThread
                aiBtnDiagnose.text = "Проверить сеть с ИИ"
                aiBtnDiagnose.isEnabled = true
                toast("Ошибка: ${e.message}")
            }
        }
    }
}

internal fun MainActivity.showDiagnoseDialog(res: JSONObject) {
    if (!isUiAlive()) return
    val rootCause = res.optString("root_cause", "—")
    val severity = res.optString("severity", "low").trim().lowercase()
    val actions = res.optJSONArray("actions")?.let { arr ->
        (0 until arr.length()).mapNotNull { arr.optString(it).takeIf { s -> s.isNotBlank() } }
    } ?: emptyList()
    val explanation = res.optString("explanation", "")
    val sevColor = when (severity) {
        "critical", "high" -> ZColors.ERR
        "medium" -> ZColors.WARN
        else -> ZColors.T1
    }
    val content = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        setPadding(dp(18), dp(8), dp(18), dp(6))
        setBackgroundColor(Color.WHITE)
    }
    content.addView(TextView(this).apply {
        text = "Причина: $rootCause"
        textSize = 13f
        typeface = Typeface.DEFAULT_BOLD
        setTextColor(sevColor)
        setPadding(0, 0, 0, dp(6))
    })
    content.addView(TextView(this).apply {
        text = "Уровень: ${severity.uppercase()}"
        textSize = 11.5f
        setTextColor(sevColor)
        setPadding(0, 0, 0, dp(8))
    })
    if (explanation.isNotBlank()) {
        content.addView(TextView(this).apply {
            text = explanation
            textSize = 12f
            setTextColor(ZColors.T2)
            setPadding(0, 0, 0, dp(10))
        })
    }
    if (actions.isNotEmpty()) {
        content.addView(TextView(this).apply {
            text = "Рекомендуемые действия:"
            textSize = 12f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(ZColors.T1)
            setPadding(0, 0, 0, dp(4))
        })
        actions.forEach { act ->
            content.addView(TextView(this).apply {
                text = "• $act"
                textSize = 12f
                setTextColor(ZColors.T1)
                setPadding(dp(8), dp(2), 0, dp(2))
            })
        }
    }
    trackDialog(
        AlertDialog.Builder(this, androidx.appcompat.R.style.Theme_AppCompat_Light_Dialog_Alert)
            .setTitle("ИИ-диагностика сети")
            .setView(content)
            .setPositiveButton("Ок") { _, _ -> }
            .create()
    ).show()
}

internal fun MainActivity.fetchAiModels() {
    aiBtnFetchModels.text = "…"
    aiBtnFetchModels.isEnabled = false
    val saved = persistAiInputsFromUi(syncNative = true)
    aiHasUnsavedEdits = false
    aiKeyWasEdited = false
    val cfgJson = buildAiRequestConfigJson(saved)
    runNetBg {
        try {
            val resRaw = ZGuardNative.aiFetchModels(cfgJson).orEmpty()
            val res = JSONObject(resRaw)
            runOnUiThread {
                if (!isUiAlive()) return@runOnUiThread
                aiBtnFetchModels.text = "Список"
                aiBtnFetchModels.isEnabled = true
                if (res.optBoolean("ok", false)) {
                    val models = res.optJSONArray("models")?.let { arr ->
                        (0 until arr.length()).mapNotNull { arr.optString(it).takeIf { s -> s.isNotBlank() } }
                    } ?: emptyList()
                    showModelPickerDialog(models)
                } else {
                    toast(res.optString("error", "Ошибка получения моделей"))
                }
            }
        } catch (_: UnsatisfiedLinkError) {
            runOnUiThread {
                if (!isUiAlive()) return@runOnUiThread
                aiBtnFetchModels.text = "Список"
                aiBtnFetchModels.isEnabled = true
                toast("Функция требует обновления нативной библиотеки")
            }
        } catch (e: Exception) {
            runOnUiThread {
                if (!isUiAlive()) return@runOnUiThread
                aiBtnFetchModels.text = "Список"
                aiBtnFetchModels.isEnabled = true
                toast("Ошибка: ${e.message}")
            }
        }
    }
}

internal fun MainActivity.showModelPickerDialog(models: List<String>) {
    if (!isUiAlive()) return
    if (models.isEmpty()) {
        toast("Модели не найдены")
        return
    }
    val content = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        setPadding(dp(14), dp(8), dp(14), dp(6))
        setBackgroundColor(Color.WHITE)
    }
    val scroll = ScrollView(this)
    val list = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
    scroll.addView(list)
    var dialog: AlertDialog? = null
    models.forEach { model ->
        val row = TextView(this).apply {
            text = model
            textSize = 11.5f
            typeface = Typeface.MONOSPACE
            setTextColor(ZColors.T1)
            setPadding(dp(12), dp(10), dp(12), dp(10))
            background = boxBg(ZColors.SURFACE, ZColors.BORDER, 1, 10)
            isClickable = true
            gravity = Gravity.CENTER_VERTICAL
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = dp(4) }
            setOnClickListener {
                aiUiUpdating = true
                try {
                    aiInputModel.setText(model)
                } finally {
                    aiUiUpdating = false
                }
                val cfg = persistAiInputsFromUi(syncNative = false, disableCloudSync = true).copy(model = model)
                aiHasUnsavedEdits = false
                aiKeyWasEdited = false
                prefs.saveAIConfig(cfg)
                saveAiConfigAsync(cfg)
                toast("Модель: $model")
                dialog?.dismiss()
            }
            makeDpadFocusable(this)
            attachPressFeedback(this)
        }
        list.addView(row)
    }
    content.addView(scroll, LinearLayout.LayoutParams(
        ViewGroup.LayoutParams.MATCH_PARENT, dp(360)
    ))
    dialog = trackDialog(
        AlertDialog.Builder(this, androidx.appcompat.R.style.Theme_AppCompat_Light_Dialog_Alert)
            .setTitle("Доступные модели (${models.size})")
            .setView(content)
            .setNegativeButton("Закрыть") { _, _ -> }
            .create()
    )
    dialog?.show()
}

internal fun MainActivity.testAiConnection() {
    aiBtnTestAi.text = "Проверка…"
    aiBtnTestAi.isEnabled = false
    val saved = persistAiInputsFromUi(syncNative = true)
    aiHasUnsavedEdits = false
    aiKeyWasEdited = false
    val cfgJson = buildAiRequestConfigJson(saved)
    runNetBg {
        try {
            val resRaw = ZGuardNative.aiTestConnection(cfgJson).orEmpty()
            val res = JSONObject(resRaw)
            runOnUiThread {
                if (!isUiAlive()) return@runOnUiThread
                aiBtnTestAi.text = "Проверить ИИ"
                aiBtnTestAi.isEnabled = true
                if (res.optBoolean("ok", false)) {
                    val reply = res.optString("reply", "OK")
                    toast("Соединение OK: $reply")
                } else {
                    toast(res.optString("error", "Ошибка соединения"))
                }
            }
        } catch (_: UnsatisfiedLinkError) {
            runOnUiThread {
                if (!isUiAlive()) return@runOnUiThread
                aiBtnTestAi.text = "Проверить ИИ"
                aiBtnTestAi.isEnabled = true
                toast("Функция требует обновления нативной библиотеки")
            }
        } catch (e: Exception) {
            runOnUiThread {
                if (!isUiAlive()) return@runOnUiThread
                aiBtnTestAi.text = "Проверить ИИ"
                aiBtnTestAi.isEnabled = true
                toast("Ошибка: ${e.message}")
            }
        }
    }
}
