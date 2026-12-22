let aiProviders = [];
let aiDefaultPrompts = {};
let currentPromptTab = 'tail_resolver';
let aiResolvePending = null;
let aiRoutePending = null;

async function loadAiConfig(){
  try{
    const data = await api('/api/ai/config');
    aiProviders = data.providers || [];
    aiDefaultPrompts = data.default_prompts || {};
    const sel = document.getElementById('aiProvider');
    sel.innerHTML = '';
    for(const p of aiProviders){
      const opt = document.createElement('option');
      opt.value = p.id;
      opt.textContent = p.name;
      sel.appendChild(opt);
    }
    document.getElementById('aiEnabled').checked = data.enabled;
    document.getElementById('aiSyncPanel').checked = data.sync_with_panel;
    sel.value = data.provider;
    const curProv = aiProviders.find(p => p.id === data.provider);
    const baseUrlEl = document.getElementById('aiBaseUrl');
    const modelEl = document.getElementById('aiModel');
    baseUrlEl.value = data.base_url || '';
    modelEl.value = data.model || '';
    baseUrlEl.dataset.auto = (!data.base_url || (curProv && data.base_url === curProv.default_base_url)) ? 'true' : 'false';
    modelEl.dataset.auto = (!data.model || (curProv && data.model === curProv.default_model)) ? 'true' : 'false';
    document.getElementById('aiTemp').value = data.temperature ?? 0.2;
    document.getElementById('aiTempVal').value = data.temperature ?? 0.2;
    document.getElementById('aiAutoResolve').checked = data.auto_resolve_tails;

    const badge = document.getElementById('aiKeyBadge');
    if(data.has_api_key){
      badge.textContent = 'Ключ сохранён: ' + data.api_key_masked;
      badge.classList.remove('hidden');
    }else{
      badge.classList.add('hidden');
    }
    document.getElementById('aiClearKey').checked = false;

    renderModelPills(data.provider);
    onAiToggle();

    document.getElementById('prompt_tail_resolver').value = data.prompts?.tail_resolver || aiDefaultPrompts.tail_resolver || '';
    document.getElementById('prompt_dpi_trainer').value = data.prompts?.dpi_trainer || aiDefaultPrompts.dpi_trainer || '';
    document.getElementById('prompt_routing_assistant').value = data.prompts?.routing_assistant || aiDefaultPrompts.routing_assistant || '';
    document.getElementById('prompt_network_doctor').value = data.prompts?.network_doctor || aiDefaultPrompts.network_doctor || '';
  }catch(e){
    toast('Ошибка загрузки ИИ настроек: ' + e.message);
  }
}

function renderModelPills(providerId){
  const provider = aiProviders.find(p => p.id === providerId);
  const container = document.getElementById('aiModelPills');
  const datalist = document.getElementById('aiModelList');
  container.innerHTML = '';
  datalist.innerHTML = '';
  if(provider && provider.preset_models && provider.preset_models.length){
    for(const model of provider.preset_models){
      const opt = document.createElement('option');
      opt.value = model;
      datalist.appendChild(opt);
      const pill = document.createElement('button');
      pill.type = 'button';
      pill.className = 'btn sm quiet model-pill';
      pill.textContent = model;
      pill.addEventListener('click', () => {
        const el = document.getElementById('aiModel');
        el.value = model;
        el.dataset.auto = 'true';
      });
      container.appendChild(pill);
    }
  }
}

function onProviderChange(){
  const providerId = document.getElementById('aiProvider').value;
  const provider = aiProviders.find(p => p.id === providerId);
  if(provider){
    const baseUrlEl = document.getElementById('aiBaseUrl');
    const modelEl = document.getElementById('aiModel');
    const isKnownBase = aiProviders.some(p => p.default_base_url && p.default_base_url === baseUrlEl.value);
    const isKnownModel = aiProviders.some(p => p.default_model === modelEl.value || (p.preset_models || []).includes(modelEl.value));
    if(!baseUrlEl.value || baseUrlEl.dataset.auto === 'true' || isKnownBase){
      baseUrlEl.value = provider.default_base_url || '';
      baseUrlEl.dataset.auto = 'true';
    }
    if(!modelEl.value || modelEl.dataset.auto === 'true' || isKnownModel){
      modelEl.value = provider.default_model || '';
      modelEl.dataset.auto = 'true';
    }
  }
  renderModelPills(providerId);
}

function onAiToggle(){
  const enabled = document.getElementById('aiEnabled').checked;
  document.getElementById('aiProvider').disabled = !enabled;
  document.getElementById('aiBaseUrl').disabled = !enabled;
  document.getElementById('aiModel').disabled = !enabled;
  document.getElementById('aiApiKey').disabled = !enabled;
  document.getElementById('aiTemp').disabled = !enabled;
  document.getElementById('aiTempVal').disabled = !enabled;
  document.getElementById('aiAutoResolve').disabled = !enabled;
  document.getElementById('aiSyncPanel').disabled = !enabled;
  document.getElementById('aiClearKey').disabled = !enabled;
  document.querySelectorAll('#promptTabs button').forEach(b => b.disabled = !enabled);
  document.querySelectorAll('#tab-ai textarea').forEach(t => t.disabled = !enabled);
  document.querySelectorAll('#tab-ai .btn:not(.keep-enabled)').forEach(b => b.disabled = !enabled);
  document.getElementById('aiResolveQuery').disabled = !enabled;
  document.getElementById('aiRouteQuery').disabled = !enabled;
}

async function saveAiConfig(){
  const provider = document.getElementById('aiProvider').value;
  const apiKeyInput = document.getElementById('aiApiKey').value;
  const clearKey = document.getElementById('aiClearKey').checked;
  const apiKey = clearKey ? '' : apiKeyInput;

  try{
    const res = await api('/api/ai/config', {
      method: 'POST',
      body: JSON.stringify({
        enabled: document.getElementById('aiEnabled').checked,
        provider: provider,
        api_key: apiKey,
        clear_api_key: clearKey,
        base_url: document.getElementById('aiBaseUrl').value,
        model: document.getElementById('aiModel').value,
        temperature: (() => { const v = parseFloat(document.getElementById('aiTempVal').value); return Number.isFinite(v) ? v : 0.2; })(),
        auto_resolve_tails: document.getElementById('aiAutoResolve').checked,
        sync_with_panel: document.getElementById('aiSyncPanel').checked,
        prompts: {
          tail_resolver: document.getElementById('prompt_tail_resolver').value,
          dpi_trainer: document.getElementById('prompt_dpi_trainer').value,
          routing_assistant: document.getElementById('prompt_routing_assistant').value,
          network_doctor: document.getElementById('prompt_network_doctor').value,
        }
      })
    });
    document.getElementById('aiApiKey').value = '';
    const badge = document.getElementById('aiKeyBadge');
    if(res.has_api_key){
      badge.textContent = 'Ключ сохранён: ' + res.api_key_masked;
      badge.classList.remove('hidden');
    }else{
      badge.classList.add('hidden');
    }
    document.getElementById('aiClearKey').checked = false;
    toast('Настройки ИИ сохранены');
  }catch(e){
    toast('Ошибка: ' + e.message);
  }
}

async function testAiConnection(){
  const provider = document.getElementById('aiProvider').value;
  const apiKey = document.getElementById('aiApiKey').value.trim();
  const hasSaved = !document.getElementById('aiKeyBadge').classList.contains('hidden');

  if(!apiKey && !hasSaved){
    toast('Введите API-ключ для проверки соединения');
    return;
  }

  try{
    const res = await api('/api/ai/test', {
      method: 'POST',
      body: JSON.stringify({
        provider: provider,
        api_key: apiKey,
        base_url: document.getElementById('aiBaseUrl').value,
        model: document.getElementById('aiModel').value,
        temperature: (() => { const v = parseFloat(document.getElementById('aiTempVal').value); return Number.isFinite(v) ? v : 0.2; })(),
      })
    });
    if(res.ok){
      toast('Соединение успешно: ' + res.response);
    }else{
      toast('Ошибка соединения: ' + res.error);
    }
  }catch(e){
    toast('Ошибка: ' + e.message);
  }
}

async function loadAiModels(){
  const provider = document.getElementById('aiProvider').value;
  const apiKey = document.getElementById('aiApiKey').value.trim();
  const hasSaved = !document.getElementById('aiKeyBadge').classList.contains('hidden');

  if(!apiKey && !hasSaved){
    toast('Введите API-ключ для загрузки моделей');
    return;
  }

  try{
    const res = await api('/api/ai/models', {
      method: 'POST',
      body: JSON.stringify({
        provider: provider,
        api_key: apiKey,
        base_url: document.getElementById('aiBaseUrl').value,
        model: document.getElementById('aiModel').value,
      })
    });
    renderModelPills(provider);
    const datalist = document.getElementById('aiModelList');
    const seen = new Set(Array.from(datalist.options).map(o => o.value));
    for(const model of (res.models || [])){
      if(!seen.has(model)){
        const opt = document.createElement('option');
        opt.value = model;
        datalist.appendChild(opt);
        seen.add(model);
      }
    }
    toast('Загружено моделей: ' + (res.models || []).length);
  }catch(e){
    toast('Ошибка: ' + e.message);
  }
}

function showPromptTab(tab){
  currentPromptTab = tab;
  document.querySelectorAll('#promptTabs button').forEach(b => {
    b.classList.toggle('active', b.dataset.promptTab === tab);
  });
  document.getElementById('prompt_tail_resolver').classList.toggle('hidden', tab !== 'tail_resolver');
  document.getElementById('prompt_dpi_trainer').classList.toggle('hidden', tab !== 'dpi_trainer');
  document.getElementById('prompt_routing_assistant').classList.toggle('hidden', tab !== 'routing_assistant');
  document.getElementById('prompt_network_doctor').classList.toggle('hidden', tab !== 'network_doctor');
}

function resetCurrentPromptToDefault(){
  document.getElementById('prompt_' + currentPromptTab).value = aiDefaultPrompts[currentPromptTab] || '';
  toast('Промпт сброшен к дефолту');
}

function resetAiPromptsToDefaults(){
  for(const k of ['tail_resolver','dpi_trainer','routing_assistant','network_doctor']){
    document.getElementById('prompt_' + k).value = aiDefaultPrompts[k] || '';
  }
  toast('Все промпты сброшены к дефолтам');
}

async function aiResolve(){
  const query = document.getElementById('aiResolveQuery').value.trim();
  if(!query){ toast('Введите сервис или запрос'); return; }
  const preview = document.getElementById('aiResolvePreview');
  preview.classList.remove('hidden');
  preview.innerHTML = '<div class="dev-meta">Запрос к ИИ…</div>';
  try{
    const res = await api('/api/ai/resolve', {
      method: 'POST',
      body: JSON.stringify({ query: query, apply: false })
    });
    aiResolvePending = res;
    preview.innerHTML = formatResolvePreview(res);
    const canApply = (res.verdict === 'vpn' || res.verdict === 'dpi') && (res.safe_dependencies?.length > 0);
    document.getElementById('aiResolveApply').classList.toggle('hidden', !canApply);
  }catch(e){
    aiResolvePending = null;
    preview.innerHTML = '<div class="err-box">Ошибка: ' + esc(e.message) + '</div>';
    document.getElementById('aiResolveApply').classList.add('hidden');
  }
}

function formatResolvePreview(res){
  const verdictText = esc(String(res.verdict || '').toUpperCase());
  let html = '<div class="stack-6">';
  html += '<div><b>Сервис:</b> ' + esc(res.service) + '</div>';
  html += '<div><b>Вердикт:</b> <span class="pill ' + (res.verdict==='vpn'?'ok':res.verdict==='dpi'?'warn':'') + '">' + verdictText + '</span></div>';
  html += '<div><b>Причина:</b> ' + esc(res.reason) + '</div>';
  if(res.safe_dependencies?.length){
    html += '<div><b>Безопасные зависимости (добавятся):</b><br><span class="mono fs-11">' + esc(res.safe_dependencies.join(', ')) + '</span></div>';
  }
  if(res.blocked_root_cdns?.length){
    html += '<div><b>Заблокированные корневые CDN (не добавятся):</b><br><span class="mono fs-11 txt-warn">' + esc(res.blocked_root_cdns.join(', ')) + '</span></div>';
  }
  html += '</div>';
  return html;
}

async function refreshListsPreserveDpi(){
  const ids = ['edVpn','edDirect','edSmart','edAuto','edSubnets','edApps','edDpi'];
  const wasDirty = typeof listsDirty !== 'undefined' && listsDirty;
  const dirtySet = (typeof dirtyListFields !== 'undefined' && dirtyListFields instanceof Set) ? new Set(dirtyListFields) : new Set(wasDirty ? ids : []);
  const saved = {};
  for(const id of ids){
    if(!dirtySet.has(id)) continue;
    const el = document.getElementById(id);
    if(el) saved[id] = el.value;
  }
  listsDirty = false;
  try{
    await refreshLists();
  }catch(e){
    listsDirty = wasDirty;
    throw e;
  }
  if(wasDirty && Object.keys(saved).length > 0){
    for(const [id, val] of Object.entries(saved)){
      const el = document.getElementById(id);
      if(el && el.value !== val){
        el.value = val;
      }
    }
    listsDirty = true;
    if(typeof dirtyListFields !== 'undefined' && dirtyListFields instanceof Set){
      for(const id of Object.keys(saved)) dirtyListFields.add(id);
    }
    toast('Изменения применены на сервере; ваши несохранённые правки сохранены');
  }
}

async function aiResolveApply(){
  if(!aiResolvePending) return;
  try{
    const res = await api('/api/ai/resolve/apply', {
      method: 'POST',
      body: JSON.stringify({
        verdict: aiResolvePending.verdict,
        domains: aiResolvePending.safe_dependencies || []
      })
    });
    if(res.applied){
      toast('Применено: ' + (res.applied.vpn_add?.length||0) + ' в VPN, ' + (res.applied.direct_add?.length||0) + ' в Direct');
      await refreshListsPreserveDpi();
    }
    aiResolvePending = null;
    document.getElementById('aiResolveApply').classList.add('hidden');
  }catch(e){
    toast('Ошибка: ' + e.message);
  }
}

async function aiRoute(){
  const query = document.getElementById('aiRouteQuery').value.trim();
  if(!query){ toast('Введите запрос'); return; }
  const preview = document.getElementById('aiRoutePreview');
  preview.classList.remove('hidden');
  preview.innerHTML = '<div class="dev-meta">Запрос к ИИ…</div>';
  try{
    const res = await api('/api/ai/route', {
      method: 'POST',
      body: JSON.stringify({ query: query, apply: false })
    });
    aiRoutePending = res;
    preview.innerHTML = formatRoutePreview(res);
    const hasChanges = (res.vpn_add?.length || res.direct_add?.length || res.smart_add?.length || res.apps_add?.length || res.apps_remove?.length);
    document.getElementById('aiRouteApply').classList.toggle('hidden', !hasChanges);
  }catch(e){
    aiRoutePending = null;
    preview.innerHTML = '<div class="err-box">Ошибка: ' + esc(e.message) + '</div>';
    document.getElementById('aiRouteApply').classList.add('hidden');
  }
}

function formatRoutePreview(res){
  let html = '<div class="stack-6">';
  html += '<div><b>Пояснение:</b> ' + esc(res.explanation) + '</div>';
  if(res.vpn_add?.length) html += '<div><b>VPN (+):</b><br><span class="mono fs-11">' + esc(res.vpn_add.join(', ')) + '</span></div>';
  if(res.direct_add?.length) html += '<div><b>Direct (+):</b><br><span class="mono fs-11">' + esc(res.direct_add.join(', ')) + '</span></div>';
  if(res.smart_add?.length) html += '<div><b>Smart DNS (+):</b><br><span class="mono fs-11">' + esc(res.smart_add.join(', ')) + '</span></div>';
  if(res.apps_add?.length) html += '<div><b>Apps (+):</b><br><span class="mono fs-11">' + esc(res.apps_add.join(', ')) + '</span></div>';
  if(res.apps_remove?.length) html += '<div><b>Apps (-):</b><br><span class="mono fs-11 txt-warn">' + esc(res.apps_remove.join(', ')) + '</span></div>';
  html += '</div>';
  return html;
}

async function aiRouteApply(){
  if(!aiRoutePending) return;
  try{
    const res = await api('/api/ai/route/apply', {
      method: 'POST',
      body: JSON.stringify({
        vpn_add: aiRoutePending.vpn_add || [],
        direct_add: aiRoutePending.direct_add || [],
        smart_add: aiRoutePending.smart_add || [],
        apps_add: aiRoutePending.apps_add || [],
        apps_remove: aiRoutePending.apps_remove || []
      })
    });
    if(res.applied){
      toast('Маршрутизация применена');
      await refreshListsPreserveDpi();
    }
    aiRoutePending = null;
    document.getElementById('aiRouteApply').classList.add('hidden');
  }catch(e){
    toast('Ошибка: ' + e.message);
  }
}

async function aiDiagnose(){
  const resultDiv = document.getElementById('aiDiagnoseResult');
  resultDiv.classList.remove('hidden');
  resultDiv.innerHTML = '<div class="dev-meta">Запуск ИИ-диагностики…</div>';
  try{
    const res = await api('/api/ai/diagnose', { method: 'POST', body: JSON.stringify({}) });
    const severityClass = res.severity === 'ok' ? 'ok' : res.severity === 'warn' ? 'warn' : 'err';
    const severityText = esc(String(res.severity || '').toUpperCase());
    let html = '<div class="stack-8">';
    html += '<div><b>Серьёзность:</b> <span class="pill ' + severityClass + '">' + severityText + '</span></div>';
    html += '<div><b>Резюме:</b> ' + esc(res.summary) + '</div>';
    if(res.root_cause) html += '<div><b>Причина:</b> ' + esc(res.root_cause) + '</div>';
    if(res.actions?.length){
      html += '<div><b>Рекомендуемые действия:</b><ul class="diag-actions">';
      for(const a of res.actions) html += '<li>' + esc(a) + '</li>';
      html += '</ul></div>';
    }
    html += '</div>';
    resultDiv.innerHTML = html;
  }catch(e){
    resultDiv.innerHTML = '<div class="err-box">Ошибка: ' + esc(e.message) + '</div>';
  }
}

function bindAiEvents(){
  document.getElementById('aiBaseUrl').addEventListener('input', e => { e.target.dataset.auto = 'false'; });
  document.getElementById('aiModel').addEventListener('input', e => { e.target.dataset.auto = 'false'; });
  document.getElementById('aiEnabled').addEventListener('change', onAiToggle);
  document.getElementById('aiSyncPanel').addEventListener('change', onAiToggle);
  document.getElementById('aiProvider').addEventListener('change', onProviderChange);
  document.getElementById('btnLoadAiModels').addEventListener('click', loadAiModels);

  const aiTemp = document.getElementById('aiTemp');
  const aiTempVal = document.getElementById('aiTempVal');
  aiTemp.addEventListener('input', () => { aiTempVal.value = aiTemp.value; });
  aiTempVal.addEventListener('input', () => { aiTemp.value = aiTempVal.value; });

  document.getElementById('btnSaveAiConfig').addEventListener('click', saveAiConfig);
  document.getElementById('btnTestAi').addEventListener('click', testAiConnection);
  document.getElementById('btnResetAllPrompts').addEventListener('click', resetAiPromptsToDefaults);

  document.querySelectorAll('#promptTabs button').forEach(btn => {
    btn.addEventListener('click', () => showPromptTab(btn.dataset.promptTab));
  });

  document.getElementById('btnResetPrompt').addEventListener('click', resetCurrentPromptToDefault);
  document.getElementById('btnSaveAiPrompts').addEventListener('click', saveAiConfig);
  document.getElementById('btnAiResolve').addEventListener('click', aiResolve);
  document.getElementById('aiResolveApply').addEventListener('click', aiResolveApply);
  document.getElementById('btnAiRoute').addEventListener('click', aiRoute);
  document.getElementById('aiRouteApply').addEventListener('click', aiRouteApply);
  document.getElementById('btnAiDiagnose').addEventListener('click', aiDiagnose);
}

bindAiEvents();
