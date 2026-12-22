use std::collections::{HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::sync::mpsc::Sender;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use tokio::sync::mpsc as tokio_mpsc;

use zguard_core::ai::{
    diagnose_network, list_ai_models, resolve_tail, suggest_dpi_candidates,
    suggest_routing_with_smart, test_ai_connection, DpiCandidate, DpiTelemetryLog,
    NetworkDiagSnapshot, PingInfo, RoutingSuggestion, TailResolution,
};
use zguard_core::lists::{AUTO_FILE, DIRECT_FILE, SMART_FILE, VPN_FILE};
use zguard_core::{load_ai_config, LogBuffer, RoutingMode};
use zguard_dpi::{DpiStrategy, DEFAULT_DPI_CONFIG_LUA, DPI_CONFIG_FILE};
use zguard_proto::{AiConfig, AppConfig, Profile, Transport};
use zguard_windows::list_running_processes;

use crate::prefs::{ai_config_has_credentials, write_private_atomic, UiPrefs};

use super::probes::{
    collect_adapters, detect_conflicting_tuns, ping, probe_is_better, probe_local_dns,
    run_dpi_benchmark_cancellable,
};
use super::session::{restart_dpi, restart_dpi_with_pause, Session};
use super::{
    extract_panel_port, lists_state_fingerprint, push_cloud_soon, BackendEvent, Command,
    PendingInterrupt,
};

pub fn ensure_dpi_config_file(dir: &Path) -> String {
    let path = dir.join(DPI_CONFIG_FILE);
    match std::fs::read_to_string(&path) {
        Ok(text) if !text.trim().is_empty() => text,
        _ => {
            let _ = write_private_atomic(&path, DEFAULT_DPI_CONFIG_LUA.as_bytes());
            DEFAULT_DPI_CONFIG_LUA.to_string()
        }
    }
}

pub(super) fn read_list_lines(path: &Path) -> Vec<String> {
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(str::to_string)
        .collect()
}

pub(super) fn is_valid_list_entry(entry: &str) -> bool {
    !entry.is_empty()
        && !entry.starts_with('#')
        && entry.len() <= 253
        && !entry.chars().any(|c| c.is_control() || c.is_whitespace())
}

pub(super) fn is_valid_app_exe(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && !value.contains('/')
        && !value.contains('\\')
        && !value.contains("..")
        && !value.chars().any(|c| c.is_control() || c.is_whitespace())
}

pub(super) fn append_unique_lines(path: &Path, lines: &[String]) -> Result<usize> {
    let raw = std::fs::read_to_string(path).unwrap_or_default();
    let mut existing = read_list_lines(path);
    let mut added_lines = Vec::new();
    for line in lines {
        let normalized = line.trim().to_ascii_lowercase();
        if !is_valid_list_entry(&normalized) {
            continue;
        }
        if !existing
            .iter()
            .any(|item| item.eq_ignore_ascii_case(&normalized))
        {
            existing.push(normalized.clone());
            added_lines.push(normalized);
        }
    }
    if !added_lines.is_empty() {
        let mut out = raw;
        if !out.is_empty() && !out.ends_with('\n') {
            out.push('\n');
        }
        for line in &added_lines {
            out.push_str(line);
            out.push('\n');
        }
        write_private_atomic(path, out.as_bytes())
            .with_context(|| format!("write {}", path.display()))?;
    }
    Ok(added_lines.len())
}

fn apply_tail_resolution(dir: &Path, tail: &TailResolution) -> Result<usize> {
    let target = match tail.verdict.trim().to_ascii_lowercase().as_str() {
        "vpn" => VPN_FILE,
        "dpi" => DIRECT_FILE,
        _ => return Ok(0),
    };
    append_unique_lines(&dir.join(target), &tail.safe_dependencies)
}

pub(super) fn apply_routing_suggestion(
    dir: &Path,
    suggestion: &RoutingSuggestion,
) -> Result<usize> {
    let mut changed = 0usize;
    let (safe_vpn, _) = zguard_core::filter_safe_tail_domains(&suggestion.vpn_add);
    let (safe_smart, _) = zguard_core::filter_safe_tail_domains(&suggestion.smart_add);
    changed += append_unique_lines(&dir.join(VPN_FILE), &safe_vpn)?;
    changed += append_unique_lines(&dir.join(DIRECT_FILE), &suggestion.direct_add)?;
    changed += append_unique_lines(&dir.join(SMART_FILE), &safe_smart)?;
    if !suggestion.apps_add.is_empty() || !suggestion.apps_remove.is_empty() {
        let cfg_path = dir.join("app-config.json");
        let mut cfg = AppConfig::load(&cfg_path).unwrap_or_default();
        let before = cfg.apps.clone();
        for exe in &suggestion.apps_remove {
            cfg.apps.retain(|a| !a.eq_ignore_ascii_case(exe.trim()));
        }
        for exe in &suggestion.apps_add {
            let mut value = exe.trim().to_ascii_lowercase();
            if !is_valid_app_exe(&value) {
                continue;
            }
            if !value.ends_with(".exe") {
                value.push_str(".exe");
            }
            if !cfg.apps.iter().any(|a| a.eq_ignore_ascii_case(&value)) {
                cfg.apps.push(value);
            }
        }
        cfg.apps.sort();
        cfg.apps.dedup();
        if cfg.apps != before {
            cfg.save(&cfg_path)?;
            changed += 1;
        }
    }
    Ok(changed)
}

fn effective_ai_config(local: &Option<(AiConfig, bool)>, dir: &Path) -> Option<AiConfig> {
    let (cfg, use_vps) = match local {
        Some((cfg, use_vps)) => (cfg.clone(), *use_vps),
        None => {
            let prefs = UiPrefs::load(&dir.join("ui-prefs.json"));
            (prefs.ai_config, prefs.use_vps_ai_sync)
        }
    };
    let mut resolved = cfg;
    resolved.normalize();
    if use_vps {
        if let Ok(mut synced) = load_ai_config(dir) {
            if ai_config_has_credentials(&synced) {
                synced.normalize();
                synced.enabled = resolved.enabled;
                return Some(synced);
            }
        }
    }
    Some(resolved)
}

pub(super) fn resolve_use_vps_ai_sync(ai_prefs: &Option<(AiConfig, bool)>, dir: &Path) -> bool {
    ai_prefs
        .as_ref()
        .map(|(_, use_vps)| *use_vps)
        .unwrap_or_else(|| UiPrefs::load(&dir.join("ui-prefs.json")).use_vps_ai_sync)
}

/// Конфиг из UI имеет приоритет; disk `ai-config.json` подмешивается только
/// если ключ пуст И включена синхронизация с панелью.
fn resolve_ui_ai_config(
    mut config: AiConfig,
    ai_prefs: &Option<(AiConfig, bool)>,
    dir: &Path,
) -> AiConfig {
    let use_vps = resolve_use_vps_ai_sync(ai_prefs, dir);
    if !ai_config_has_credentials(&config) && use_vps {
        if let Ok(synced) = load_ai_config(dir) {
            if ai_config_has_credentials(&synced) {
                config = synced;
            }
        }
    }
    config.normalize();
    config
}

fn host_matches_domain_list(host: &str, list: &[String]) -> bool {
    let h = host.trim().to_ascii_lowercase();
    list.iter().any(|entry| {
        let e = entry.trim().trim_start_matches('.').to_ascii_lowercase();
        !e.is_empty()
            && (h == e
                || (h.len() > e.len()
                    && h.ends_with(&e)
                    && h.as_bytes()[h.len() - e.len() - 1] == b'.'))
    })
}

pub(super) fn benchmark_targets(dir: &Path) -> Vec<String> {
    let vpn_domains = read_list_lines(&dir.join(VPN_FILE));
    let mut targets: Vec<String> = read_list_lines(&dir.join(DIRECT_FILE))
        .into_iter()
        .filter(|d| {
            d.contains('.')
                && !d.contains('*')
                && !d.contains('/')
                && !d.ends_with(".ru")
                && !d.ends_with(".su")
                && !d.ends_with(".by")
                && !d.ends_with(".kz")
                && !host_matches_domain_list(d, &vpn_domains)
        })
        .take(2)
        .collect();
    for fallback in ["discord.com", "cloudflare.com"] {
        if targets.len() >= 2 {
            break;
        }
        if !host_matches_domain_list(fallback, &vpn_domains)
            && !targets.iter().any(|t| t.eq_ignore_ascii_case(fallback))
        {
            targets.push(fallback.to_string());
        }
    }
    targets
}

fn sanitized_log_tail(logs: &LogBuffer) -> String {
    let lines = logs.snapshot();
    let start = lines.len().saturating_sub(30);
    let joined = lines[start..].join("\n");
    DpiTelemetryLog::redact_secrets(&joined)
        .chars()
        .take(4000)
        .collect()
}

pub(super) fn spawn_ai_test(
    config: AiConfig,
    ai_prefs: &Option<(AiConfig, bool)>,
    lists_dir: &Path,
    events: &Sender<BackendEvent>,
    logs: &Arc<LogBuffer>,
) {
    let events_c = events.clone();
    let logs_c = logs.clone();
    let resolved = resolve_ui_ai_config(config, ai_prefs, lists_dir);
    tokio::spawn(async move {
        let result = test_ai_connection(&resolved)
            .await
            .map_err(|error| format!("{error:#}"));
        match &result {
            Ok(reply) => logs_c.log(format!("[AI] тест соединения OK: {reply}")),
            Err(error) => logs_c.log(format!("[AI] тест соединения: {error}")),
        }
        let _ = events_c.send(BackendEvent::AiTestResult(result));
    });
}

pub(super) fn spawn_ai_fetch_models(
    config: AiConfig,
    ai_prefs: &Option<(AiConfig, bool)>,
    lists_dir: &Path,
    events: &Sender<BackendEvent>,
    logs: &Arc<LogBuffer>,
) {
    let events_c = events.clone();
    let logs_c = logs.clone();
    let resolved = resolve_ui_ai_config(config, ai_prefs, lists_dir);
    tokio::spawn(async move {
        let result = list_ai_models(&resolved)
            .await
            .map_err(|error| format!("{error:#}"));
        match &result {
            Ok(models) => logs_c.log(format!("[AI] моделей получено: {}", models.len())),
            Err(error) => logs_c.log(format!("[AI] список моделей: {error}")),
        }
        let _ = events_c.send(BackendEvent::AiModelsLoaded(result));
    });
}

pub(super) fn spawn_ai_resolve_tail(
    query: String,
    ai_prefs: &Option<(AiConfig, bool)>,
    lists_dir: &Path,
    events: &Sender<BackendEvent>,
    logs: &Arc<LogBuffer>,
) {
    let events_c = events.clone();
    let logs_c = logs.clone();
    let resolved = effective_ai_config(ai_prefs, lists_dir);
    let existing_vpn = read_list_lines(&lists_dir.join(VPN_FILE));
    let existing_direct = read_list_lines(&lists_dir.join(DIRECT_FILE));
    tokio::spawn(async move {
        let Some(mut cfg) = resolved else {
            let _ = events_c.send(BackendEvent::AiTailResult {
                manual: true,
                result: Err("ИИ не настроен".into()),
            });
            return;
        };
        cfg.normalize();
        if !ai_config_has_credentials(&cfg) {
            let _ = events_c.send(BackendEvent::AiTailResult {
                manual: true,
                result: Err("Не задан API-ключ ИИ (Настройки → ИИ-агент)".into()),
            });
            return;
        }
        let result = resolve_tail(&cfg, &query, &existing_vpn, &existing_direct)
            .await
            .map_err(|error| format!("{error:#}"));
        if let Ok(ref res) = result {
            logs_c.log(format!(
                "[AI] хвост {}: verdict={} deps={} safe={}",
                query,
                res.verdict,
                res.dependencies.len(),
                res.safe_dependencies.len()
            ));
        } else if let Err(ref error) = result {
            logs_c.log(format!("[AI] хвост {query}: {error}"));
        }
        let _ = events_c.send(BackendEvent::AiTailResult {
            manual: true,
            result,
        });
    });
}

pub(super) fn handle_ai_apply_tail(
    tail: &TailResolution,
    lists_dir: &Path,
    session: Option<&Session>,
    cmd_tx: &tokio_mpsc::UnboundedSender<Command>,
    events: &Sender<BackendEvent>,
    logs: &Arc<LogBuffer>,
) {
    match apply_tail_resolution(lists_dir, tail) {
        Ok(added) => {
            let _ = cmd_tx.send(Command::ReloadRules);
            let _ = events.send(BackendEvent::AiListsApplied);
            let msg = if added == 0 {
                format!("ИИ: хвост «{}» уже в списках", tail.service)
            } else {
                format!(
                    "ИИ: добавлено {} доменов хвоста «{}» ({})",
                    added, tail.service, tail.verdict
                )
            };
            if added > 0 {
                if let Some(s) = session {
                    push_cloud_soon(lists_dir, &s.config, &s.lists, &s.lists_url, logs);
                }
            }
            logs.log(format!("[AI] {msg}"));
            let _ = events.send(BackendEvent::Notice(msg));
        }
        Err(error) => {
            logs.log(format!("[AI] применение хвоста: {error:#}"));
            let _ = events.send(BackendEvent::Notice(format!(
                "Ошибка применения ИИ: {error}"
            )));
        }
    }
}

pub(super) fn handle_ai_train_dpi(
    session: Option<&Session>,
    session_id: u64,
    ai_prefs: &Option<(AiConfig, bool)>,
    lists_dir: &Path,
    cmd_tx: &tokio_mpsc::UnboundedSender<Command>,
    events: &Sender<BackendEvent>,
    logs: &Arc<LogBuffer>,
) -> bool {
    let Some(s) = session else {
        let _ = events.send(BackendEvent::AiDpiResult(Err(
            "ИИ-тренер DPI доступен только при активном подключении VPN".into(),
        )));
        return false;
    };
    if s.routing != RoutingMode::Split {
        let _ = events.send(BackendEvent::AiDpiResult(Err(
            "ИИ-тренер DPI работает только в режиме раздельной маршрутизации".into(),
        )));
        return false;
    }
    let Some(mut cfg) = effective_ai_config(ai_prefs, lists_dir) else {
        let _ = events.send(BackendEvent::AiDpiResult(Err("ИИ не настроен".into())));
        return false;
    };
    cfg.normalize();
    if !ai_config_has_credentials(&cfg) {
        let _ = events.send(BackendEvent::AiDpiResult(Err(
            "Не задан API-ключ ИИ (Настройки → ИИ-агент)".into(),
        )));
        return false;
    }
    let telemetry_events = s.telemetry.snapshot();
    let current_strategy = std::fs::read_to_string(lists_dir.join(DPI_CONFIG_FILE))
        .unwrap_or_else(|_| ensure_dpi_config_file(lists_dir));
    let logs_c = logs.clone();
    let tx_c = cmd_tx.clone();
    tokio::spawn(async move {
        let result = suggest_dpi_candidates(&cfg, &telemetry_events, &current_strategy)
            .await
            .map_err(|error| format!("{error:#}"));
        match &result {
            Ok(list) => logs_c.log(format!(
                "[AI] DPI-тренер предложил кандидатов: {}",
                list.len()
            )),
            Err(error) => logs_c.log(format!("[AI] DPI-тренер: {error}")),
        }
        let _ = tx_c.send(Command::AiDpiCandidates { session_id, result });
    });
    true
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn handle_ai_dpi_candidates(
    result: Result<Vec<DpiCandidate>, String>,
    session: &mut Option<Session>,
    desired: &mut Option<(Profile, AppConfig)>,
    lists_dir: &Path,
    cmd_tx: &tokio_mpsc::UnboundedSender<Command>,
    events: &Sender<BackendEvent>,
    logs: &Arc<LogBuffer>,
    commands: &mut tokio_mpsc::UnboundedReceiver<Command>,
    deferred_cmds: &mut VecDeque<Command>,
) -> Option<PendingInterrupt> {
    let candidates = match result {
        Ok(list) => list,
        Err(error) => {
            let _ = events.send(BackendEvent::AiDpiResult(Err(error)));
            return None;
        }
    };
    let Some(s) = session.as_mut() else {
        let _ = events.send(BackendEvent::AiDpiResult(Err(
            "VPN отключён во время теста DPI".into(),
        )));
        return None;
    };
    if s.routing != RoutingMode::Split {
        let _ = events.send(BackendEvent::AiDpiResult(Err(
            "ИИ-тренер DPI работает только в режиме раздельной маршрутизации".into(),
        )));
        return None;
    }
    let old_strategy = std::fs::read_to_string(lists_dir.join(DPI_CONFIG_FILE))
        .unwrap_or_else(|_| ensure_dpi_config_file(lists_dir));
    let mut valid: Vec<(DpiCandidate, String)> = Vec::new();
    for cand in candidates.into_iter().take(3) {
        match DpiStrategy::parse(&cand.config) {
            Ok(strategy) => valid.push((cand, strategy.summary())),
            Err(error) => logs.log(format!(
                "[AI] кандидат DPI «{}» отклонён парсером: {error}",
                cand.label
            )),
        }
    }
    if valid.is_empty() {
        let _ = events.send(BackendEvent::AiDpiResult(Err(
            "ИИ не предложил валидных стратегий DPI".into(),
        )));
        return None;
    }
    let targets = benchmark_targets(lists_dir);
    logs.log(format!("[AI] DPI-бенчмарк целей: {}", targets.join(", ")));
    if let Some(dpi) = s.dpi.as_ref() {
        dpi.set_autolearn_paused(true);
    }
    let (baseline, mut bench_interrupt) =
        run_dpi_benchmark_cancellable(&targets, commands, deferred_cmds).await;
    if let Some(intr) = bench_interrupt.take() {
        let _ = events.send(BackendEvent::AiDpiResult(Err(
            "ИИ-тренер DPI прерван отключением".into(),
        )));
        if let Some(old) = session.take() {
            old.stop().await;
        }
        return Some(intr);
    }
    logs.log(format!(
        "[AI] DPI baseline: {}/{}, {} Б, {} мс",
        baseline.successes, baseline.targets, baseline.bytes, baseline.avg_latency_ms
    ));
    let mut best_idx: Option<usize> = None;
    let mut best_probe = baseline;
    let mut bench_lines: Vec<String> = Vec::new();
    for (idx, (cand, label)) in valid.iter().enumerate() {
        let cand_name = cand.label.clone();
        if let Err(error) = restart_dpi_with_pause(
            s,
            &cand.config,
            lists_dir,
            cmd_tx,
            logs,
            label.clone(),
            true,
        ) {
            logs.log(format!("[AI] DPI «{cand_name}» не запущен: {error:#}"));
            bench_lines.push(format!("{cand_name}: ошибка запуска"));
            continue;
        }
        let (probe, intr) = run_dpi_benchmark_cancellable(&targets, commands, deferred_cmds).await;
        if intr.is_some() {
            bench_interrupt = intr;
            break;
        }
        let improved = probe_is_better(&probe, &best_probe);
        logs.log(format!(
            "[AI] DPI «{cand_name}» ({label}): {}/{}, {} Б, {} мс -> {}",
            probe.successes,
            probe.targets,
            probe.bytes,
            probe.avg_latency_ms,
            if improved { "лучше" } else { "хуже" }
        ));
        bench_lines.push(format!(
            "{cand_name}: {}/{} OK, {} Б, {} мс",
            probe.successes, probe.targets, probe.bytes, probe.avg_latency_ms
        ));
        if improved {
            best_idx = Some(idx);
            best_probe = probe;
        }
    }
    if let Some(intr) = bench_interrupt {
        let _ = events.send(BackendEvent::AiDpiResult(Err(
            "ИИ-тренер DPI прерван отключением".into(),
        )));
        if let Some(old) = session.take() {
            old.stop().await;
        }
        return Some(intr);
    }
    let mut rolled_back = false;
    let outcome = if let Some(idx) = best_idx {
        let cand = &valid[idx].0;
        let label = &valid[idx].1;
        match restart_dpi(s, &cand.config, lists_dir, cmd_tx, logs, label.clone()) {
            Ok(()) => {
                match write_private_atomic(&lists_dir.join(DPI_CONFIG_FILE), cand.config.as_bytes())
                {
                    Ok(()) => {
                        s.config.stream_a_args = cand.config.clone();
                        if let Some((_, desired_cfg)) = desired.as_mut() {
                            desired_cfg.stream_a_args = cand.config.clone();
                        }
                        s.last_lists_fingerprint = lists_state_fingerprint(lists_dir);
                        push_cloud_soon(lists_dir, &s.config, &s.lists, &s.lists_url, logs);
                        let _ = events.send(BackendEvent::AiListsApplied);
                        Ok(format!(
                            "ИИ-тренер DPI: применена стратегия «{}» ({}) — {}/{}, {} Б, {} мс. {}",
                            cand.label,
                            label,
                            best_probe.successes,
                            best_probe.targets,
                            best_probe.bytes,
                            best_probe.avg_latency_ms,
                            bench_lines.join(" | ")
                        ))
                    }
                    Err(error) => {
                        let _ = restart_dpi(
                            s,
                            &old_strategy,
                            lists_dir,
                            cmd_tx,
                            logs,
                            "rollback".into(),
                        );
                        rolled_back = true;
                        Err(format!(
                            "Не удалось сохранить dpi-config.lua: {error} — выполнен откат"
                        ))
                    }
                }
            }
            Err(error) => {
                let _ = restart_dpi(s, &old_strategy, lists_dir, cmd_tx, logs, "rollback".into());
                rolled_back = true;
                Err(format!(
                    "Не удалось запустить лучшую стратегию: {error:#} — выполнен откат"
                ))
            }
        }
    } else {
        let rollback_started = Instant::now();
        match restart_dpi(s, &old_strategy, lists_dir, cmd_tx, logs, "rollback".into()) {
            Ok(()) => {
                rolled_back = true;
                Ok(format!(
                    "ИИ-тренер DPI: улучшения нет, выполнен откат к исходной стратегии за {} мс. {}",
                    rollback_started.elapsed().as_millis(),
                    bench_lines.join(" | ")
                ))
            }
            Err(error) => {
                rolled_back = true;
                Err(format!(
                    "ИИ-тренер DPI: улучшения нет, но откат не удался: {error:#}"
                ))
            }
        }
    };
    if rolled_back {
        logs.log("[AI] DPI-тренер: выполнен откат стратегии");
    }
    let _ = events.send(BackendEvent::AiDpiResult(outcome));
    None
}

pub(super) fn spawn_ai_suggest_routing(
    text: String,
    session: Option<&Session>,
    ai_prefs: &Option<(AiConfig, bool)>,
    lists_dir: &Path,
    events: &Sender<BackendEvent>,
    logs: &Arc<LogBuffer>,
) {
    let events_c = events.clone();
    let logs_c = logs.clone();
    let resolved = effective_ai_config(ai_prefs, lists_dir);
    let existing_vpn = read_list_lines(&lists_dir.join(VPN_FILE));
    let existing_direct = read_list_lines(&lists_dir.join(DIRECT_FILE));
    let existing_smart = read_list_lines(&lists_dir.join(SMART_FILE));
    let existing_apps = session.map(|s| s.config.apps.clone()).unwrap_or_else(|| {
        AppConfig::load(lists_dir.join("app-config.json"))
            .map(|cfg| cfg.apps)
            .unwrap_or_default()
    });
    tokio::spawn(async move {
        let Some(mut cfg) = resolved else {
            let _ = events_c.send(BackendEvent::AiRoutingPreview(Err("ИИ не настроен".into())));
            return;
        };
        cfg.normalize();
        if !ai_config_has_credentials(&cfg) {
            let _ = events_c.send(BackendEvent::AiRoutingPreview(Err(
                "Не задан API-ключ ИИ (Настройки → ИИ-агент)".into(),
            )));
            return;
        }
        let running = tokio::task::spawn_blocking(|| {
            list_running_processes()
                .into_iter()
                .map(|p| p.exe)
                .collect::<Vec<_>>()
        })
        .await
        .unwrap_or_default();
        let result = suggest_routing_with_smart(
            &cfg,
            &text,
            &running,
            &existing_vpn,
            &existing_direct,
            &existing_smart,
            &existing_apps,
        )
        .await
        .map_err(|error| format!("{error:#}"));
        if let Ok(ref s) = result {
            logs_c.log(format!(
                "[AI] маршруты: vpn+{} direct+{} smart+{} apps+{}/-{}",
                s.vpn_add.len(),
                s.direct_add.len(),
                s.smart_add.len(),
                s.apps_add.len(),
                s.apps_remove.len()
            ));
        } else if let Err(ref error) = result {
            logs_c.log(format!("[AI] маршруты: {error}"));
        }
        let _ = events_c.send(BackendEvent::AiRoutingPreview(result));
    });
}

#[allow(clippy::too_many_arguments)]
pub(super) fn handle_ai_apply_routing(
    suggestion: &RoutingSuggestion,
    lists_dir: &Path,
    session: &mut Option<Session>,
    desired: &mut Option<(Profile, AppConfig)>,
    cmd_tx: &tokio_mpsc::UnboundedSender<Command>,
    events: &Sender<BackendEvent>,
    logs: &Arc<LogBuffer>,
) {
    match apply_routing_suggestion(lists_dir, suggestion) {
        Ok(changed) => {
            if let Some(s) = session.as_mut() {
                if let Ok(cfg) = AppConfig::load(lists_dir.join("app-config.json")) {
                    s.config.apps = cfg.apps.clone();
                    if let Some((_, ref mut desired_cfg)) = desired {
                        desired_cfg.apps = cfg.apps;
                    }
                }
            }
            if changed > 0 {
                if let Some(s) = session.as_ref() {
                    push_cloud_soon(lists_dir, &s.config, &s.lists, &s.lists_url, logs);
                }
            }
            let _ = cmd_tx.send(Command::ReloadRules);
            let _ = events.send(BackendEvent::AiListsApplied);
            let msg = format!("ИИ: применено изменений маршрутизации: {changed}");
            logs.log(format!("[AI] {msg}"));
            let _ = events.send(BackendEvent::Notice(msg));
        }
        Err(error) => {
            logs.log(format!("[AI] применение маршрутов: {error:#}"));
            let _ = events.send(BackendEvent::Notice(format!(
                "Ошибка применения ИИ: {error}"
            )));
        }
    }
}

pub(super) fn spawn_ai_diagnose(
    session: Option<&Session>,
    desired: Option<&(Profile, AppConfig)>,
    ai_prefs: &Option<(AiConfig, bool)>,
    lists_dir: &Path,
    events: &Sender<BackendEvent>,
    logs: &Arc<LogBuffer>,
) {
    let events_c = events.clone();
    let logs_c = logs.clone();
    let resolved = effective_ai_config(ai_prefs, lists_dir);
    let log_tail = sanitized_log_tail(logs);
    let (transport, alt_port, srv_ip) = desired
        .map(|(prof, _)| {
            (
                match prof.transport_kind() {
                    Transport::UdpWgobfs => "udp_wgobfs",
                    Transport::IcmpCgnat => "icmp_cgnat",
                }
                .to_string(),
                prof.alt_port,
                prof.wg
                    .server_ip
                    .parse::<Ipv4Addr>()
                    .unwrap_or(Ipv4Addr::new(10, 66, 66, 1)),
            )
        })
        .unwrap_or_else(|| ("udp_wgobfs".to_string(), 0, Ipv4Addr::new(10, 66, 66, 1)));
    let diag_panel_port = session
        .and_then(|s| s.ping_port)
        .or_else(|| desired.and_then(|(prof, _)| extract_panel_port(&prof.routing.lists_url)));
    tokio::spawn(async move {
        let Some(mut cfg) = resolved else {
            let _ = events_c.send(BackendEvent::AiDiagResult(Err("ИИ не настроен".into())));
            return;
        };
        cfg.normalize();
        if !ai_config_has_credentials(&cfg) {
            let _ = events_c.send(BackendEvent::AiDiagResult(Err(
                "Не задан API-ключ ИИ (Настройки → ИИ-агент)".into(),
            )));
            return;
        }
        let adapters = tokio::time::timeout(
            Duration::from_secs(12),
            tokio::task::spawn_blocking(collect_adapters),
        )
        .await
        .ok()
        .and_then(std::result::Result::ok)
        .unwrap_or_default();
        let conflicting_tuns = detect_conflicting_tuns(&adapters);
        let dns_bind = probe_local_dns().await;
        let ping_10_66_66_1 = match ping(Some(srv_ip), diag_panel_port).await {
            Some(ms) => PingInfo {
                rtt_ms: Some(ms),
                success: true,
            },
            None => PingInfo {
                rtt_ms: None,
                success: false,
            },
        };
        let snapshot = NetworkDiagSnapshot {
            adapters,
            conflicting_tuns,
            dns_bind,
            ping_10_66_66_1,
            transport,
            alt_port,
            log_tail,
        };
        let result = diagnose_network(&cfg, &snapshot)
            .await
            .map_err(|error| format!("{error:#}"));
        if let Ok(ref diag) = result {
            logs_c.log(format!(
                "[AI] доктор сети: {} — {}",
                diag.severity, diag.summary
            ));
        } else if let Err(ref error) = result {
            logs_c.log(format!("[AI] доктор сети: {error}"));
        }
        let _ = events_c.send(BackendEvent::AiDiagResult(result));
    });
}

#[allow(clippy::too_many_arguments)]
pub(super) fn maybe_auto_resolve_tail(
    lists_dir: &Path,
    ai_prefs: &Option<(AiConfig, bool)>,
    ai_tail_seen: &mut HashSet<String>,
    ai_tail_last: &mut Option<Instant>,
    cmd_tx: &tokio_mpsc::UnboundedSender<Command>,
    events: &Sender<BackendEvent>,
    logs: &Arc<LogBuffer>,
) -> bool {
    let lines: Vec<String> = read_list_lines(&lists_dir.join(AUTO_FILE));
    let ai_ready = effective_ai_config(ai_prefs, lists_dir).and_then(|mut cfg| {
        cfg.normalize();
        (cfg.enabled && cfg.auto_resolve_tails && ai_config_has_credentials(&cfg)).then_some(cfg)
    });
    let Some(cfg) = ai_ready else {
        for domain in &lines {
            ai_tail_seen.insert(domain.to_ascii_lowercase());
        }
        return false;
    };

    let mut unseen_domains: Vec<String> = Vec::new();
    for domain in &lines {
        let key = domain.to_ascii_lowercase();
        if ai_tail_seen.contains(&key) {
            continue;
        }
        if key.parse::<IpAddr>().is_ok() {
            ai_tail_seen.insert(key);
            continue;
        }
        if !unseen_domains.iter().any(|d| d == &key) {
            unseen_domains.push(key);
        }
    }

    let Some(domain) = unseen_domains.first().cloned() else {
        return false;
    };
    let cooldown_ok = ai_tail_last.is_none_or(|last| last.elapsed() >= Duration::from_secs(10));
    if !cooldown_ok {
        return true;
    }

    ai_tail_seen.insert(domain.clone());
    *ai_tail_last = Some(Instant::now());
    let events_c = events.clone();
    let logs_c = logs.clone();
    let tx_c = cmd_tx.clone();
    let existing_vpn = read_list_lines(&lists_dir.join(VPN_FILE));
    let existing_direct = read_list_lines(&lists_dir.join(DIRECT_FILE));
    tokio::spawn(async move {
        match resolve_tail(&cfg, &domain, &existing_vpn, &existing_direct).await {
            Ok(res) => {
                logs_c.log(format!(
                    "[AI-AUTO] {} -> {} ({} доменов хвоста)",
                    domain,
                    res.verdict,
                    res.safe_dependencies.len()
                ));
                let _ = events_c.send(BackendEvent::AiTailResult {
                    manual: false,
                    result: Ok(res.clone()),
                });
                let _ = tx_c.send(Command::AiApplyTail(res));
            }
            Err(error) => {
                logs_c.log(format!("[AI-AUTO] {domain}: {error:#}"));
                let _ = events_c.send(BackendEvent::AiTailResult {
                    manual: false,
                    result: Err(format!("{error:#}")),
                });
            }
        }
    });
    unseen_domains.len() > 1
}
