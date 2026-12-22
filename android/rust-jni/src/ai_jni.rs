use anyhow::{Context, Result};
use jni::objects::{JClass, JString};
use jni::sys::jstring;
use jni::JNIEnv;
use zguard_core::ai::{
    diagnose_network, list_ai_models, resolve_tail, test_ai_connection, AdapterInfo, DnsBindInfo,
    DpiTelemetryLog, NetworkDiagSnapshot, PingInfo,
};
use zguard_core::lists::ListStore;
use zguard_core::sync::{load_ai_config, save_ai_config};
use zguard_proto::{AiConfig, AiPrompts, AiProvider};

use crate::{jni_catch, list_dir_from, TUNNEL_STORE};

fn ai_panic_json() -> String {
    serde_json::json!({"ok": false, "error": "internal Rust panic"}).to_string()
}

fn same_ai_target(a: &AiConfig, b: &AiConfig) -> bool {
    a.provider == b.provider
        && a.base_url
            .trim_end_matches('/')
            .eq_ignore_ascii_case(b.base_url.trim_end_matches('/'))
}

fn resolve_ai_config_with_stored_key(
    cfg_str: &str,
    fallback_dir: Option<&str>,
) -> Result<AiConfig> {
    let mut cfg = kotlin_ai_config_to_rust(cfg_str)?;
    if !cfg.api_key.trim().is_empty() && !cfg.api_key.ends_with("****") {
        return Ok(cfg);
    }

    let json_dir = serde_json::from_str::<serde_json::Value>(cfg_str)
        .ok()
        .and_then(|v| {
            v.get("dataDir")
                .or_else(|| v.get("data_dir"))
                .and_then(|x| x.as_str())
                .map(|s| s.trim().to_string())
        })
        .filter(|s| !s.is_empty());

    let base_dir = if let Some(d) = fallback_dir.filter(|s| !s.trim().is_empty()) {
        Some(list_dir_from(d))
    } else if let Some(d) = json_dir {
        Some(list_dir_from(&d))
    } else {
        TUNNEL_STORE
            .read()
            .ok()
            .and_then(|g| g.as_ref().map(|s| s.dir().to_path_buf()))
    };

    if let Some(base) = base_dir {
        if let Ok(existing) = load_ai_config(&base) {
            let mut existing_norm = existing.clone();
            existing_norm.normalize();
            if same_ai_target(&cfg, &existing_norm) && !existing.api_key.trim().is_empty() {
                cfg.api_key = existing.api_key;
                return Ok(cfg);
            }
        }
    }

    if cfg.api_key.ends_with("****") {
        cfg.api_key.clear();
    }
    Ok(cfg)
}

// ===== AI JNI Functions =====
// Conversion between Kotlin (camelCase, flat prompts) and Rust (snake_case, nested prompts) formats

fn kotlin_ai_config_to_rust(kotlin_json: &str) -> Result<AiConfig> {
    let v: serde_json::Value =
        serde_json::from_str(kotlin_json).context("parse Kotlin AIConfig JSON")?;

    let enabled = v.get("enabled").and_then(|x| x.as_bool()).unwrap_or(false);
    let use_cloud_sync = v
        .get("useCloudSync")
        .and_then(|x| x.as_bool())
        .unwrap_or(true);
    let provider_str = v
        .get("provider")
        .and_then(|x| x.as_str())
        .unwrap_or("openrouter");
    let api_key = v
        .get("apiKey")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string();
    let base_url = v
        .get("baseUrl")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string();
    let model = v
        .get("model")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string();
    let temperature = v.get("temperature").and_then(|x| x.as_f64()).unwrap_or(0.2) as f32;
    let auto_resolve_tails = v
        .get("autoResolveTails")
        .and_then(|x| x.as_bool())
        .unwrap_or(false);

    let provider = AiProvider::parse_loose(provider_str).unwrap_or_default();

    let prompts = AiPrompts {
        tail_resolver: v
            .get("systemPromptTails")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string(),
        dpi_trainer: v
            .get("systemPromptDpi")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string(),
        routing_assistant: v
            .get("systemPromptRoutes")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string(),
        network_doctor: v
            .get("systemPromptDoctor")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string(),
    };

    let mut cfg = AiConfig {
        enabled,
        provider,
        api_key,
        base_url,
        model,
        temperature,
        auto_resolve_tails,
        sync_with_panel: use_cloud_sync,
        prompts,
    };
    cfg.normalize();
    Ok(cfg)
}

fn rust_ai_config_to_kotlin(cfg: &AiConfig) -> serde_json::Value {
    let redacted = cfg.redacted();
    let has_key = !cfg.api_key.trim().is_empty();
    serde_json::json!({
        "enabled": redacted.enabled,
        "useCloudSync": redacted.sync_with_panel,
        "provider": redacted.provider.as_str(),
        "apiKey": "",
        "hasApiKey": has_key,
        "apiKeyMasked": redacted.api_key,
        "baseUrl": redacted.base_url,
        "model": redacted.model,
        "temperature": redacted.temperature,
        "autoResolveTails": redacted.auto_resolve_tails,
        "systemPromptTails": redacted.prompts.tail_resolver,
        "systemPromptDpi": redacted.prompts.dpi_trainer,
        "systemPromptRoutes": redacted.prompts.routing_assistant,
        "systemPromptDoctor": redacted.prompts.network_doctor,
    })
}

#[no_mangle]
pub extern "system" fn Java_ru_zguard_app_ZGuardNative_aiDefaultConfigJson(
    env: JNIEnv,
    _class: JClass,
) -> jstring {
    jni_catch(std::ptr::null_mut(), move || {
        let json = jni_catch(ai_panic_json(), || {
            let default_cfg = AiConfig::default();
            serde_json::to_string(&rust_ai_config_to_kotlin(&default_cfg)).unwrap_or_else(|e| {
                serde_json::json!({"ok": false, "error": e.to_string()}).to_string()
            })
        });
        env.new_string(json)
            .map(|s| s.into_raw())
            .unwrap_or(std::ptr::null_mut())
    })
}

#[no_mangle]
pub extern "system" fn Java_ru_zguard_app_ZGuardNative_aiGetConfig(
    mut env: JNIEnv,
    _class: JClass,
    data_dir: JString,
) -> jstring {
    jni_catch(std::ptr::null_mut(), move || {
        let dir: String = match env.get_string(&data_dir) {
            Ok(s) => s.into(),
            Err(e) => {
                let json = serde_json::json!({"ok": false, "error": e.to_string()}).to_string();
                return env
                    .new_string(json)
                    .map(|s| s.into_raw())
                    .unwrap_or(std::ptr::null_mut());
            }
        };

        let json = jni_catch(ai_panic_json(), || {
            let base = list_dir_from(&dir);
            let (cfg, exists) = match load_ai_config(&base) {
                Ok(c) => (c, true),
                Err(_) => (AiConfig::default(), false),
            };
            let mut kotlin_json = rust_ai_config_to_kotlin(&cfg);
            if let Some(obj) = kotlin_json.as_object_mut() {
                obj.insert("exists".to_string(), serde_json::Value::Bool(exists));
            }
            serde_json::to_string(&kotlin_json).unwrap_or_else(|e| {
                serde_json::json!({"ok": false, "error": e.to_string()}).to_string()
            })
        });
        env.new_string(json)
            .map(|s| s.into_raw())
            .unwrap_or(std::ptr::null_mut())
    })
}

#[no_mangle]
pub extern "system" fn Java_ru_zguard_app_ZGuardNative_aiSaveConfig(
    mut env: JNIEnv,
    _class: JClass,
    data_dir: JString,
    cfg_json: JString,
) -> jstring {
    jni_catch(std::ptr::null_mut(), move || {
        let dir: String = match env.get_string(&data_dir) {
            Ok(s) => s.into(),
            Err(e) => {
                let json = serde_json::json!({"ok": false, "error": e.to_string()}).to_string();
                return env
                    .new_string(json)
                    .map(|s| s.into_raw())
                    .unwrap_or(std::ptr::null_mut());
            }
        };
        let cfg_str: String = match env.get_string(&cfg_json) {
            Ok(s) => s.into(),
            Err(e) => {
                let json = serde_json::json!({"ok": false, "error": e.to_string()}).to_string();
                return env
                    .new_string(json)
                    .map(|s| s.into_raw())
                    .unwrap_or(std::ptr::null_mut());
            }
        };

        let json = jni_catch(ai_panic_json(), || {
            let base = list_dir_from(&dir);
            let clear_key = serde_json::from_str::<serde_json::Value>(&cfg_str)
                .ok()
                .and_then(|v| v.get("clearApiKey").and_then(|x| x.as_bool()))
                .unwrap_or(false);
            match kotlin_ai_config_to_rust(&cfg_str) {
                Ok(mut cfg) => {
                    if clear_key {
                        cfg.api_key.clear();
                    } else if cfg.api_key.trim().is_empty() || cfg.api_key.ends_with("****") {
                        if let Ok(existing) = load_ai_config(&base) {
                            let mut existing_norm = existing.clone();
                            existing_norm.normalize();
                            if same_ai_target(&cfg, &existing_norm) {
                                cfg.api_key = existing.api_key;
                            } else if cfg.api_key.ends_with("****") {
                                cfg.api_key.clear();
                            }
                        } else {
                            cfg.api_key.clear();
                        }
                    }
                    match save_ai_config(&base, &cfg) {
                        Ok(()) => {
                            let redacted = cfg.redacted();
                            serde_json::json!({
                                "ok": true,
                                "hasApiKey": !cfg.api_key.trim().is_empty(),
                                "apiKeyMasked": redacted.api_key,
                            })
                            .to_string()
                        }
                        Err(e) => {
                            serde_json::json!({"ok": false, "error": e.to_string()}).to_string()
                        }
                    }
                }
                Err(e) => serde_json::json!({"ok": false, "error": e.to_string()}).to_string(),
            }
        });
        env.new_string(json)
            .map(|s| s.into_raw())
            .unwrap_or(std::ptr::null_mut())
    })
}

#[no_mangle]
pub extern "system" fn Java_ru_zguard_app_ZGuardNative_aiFetchModels(
    mut env: JNIEnv,
    _class: JClass,
    cfg_json: JString,
) -> jstring {
    jni_catch(std::ptr::null_mut(), move || {
        let cfg_str: String = match env.get_string(&cfg_json) {
            Ok(s) => s.into(),
            Err(e) => {
                let json = serde_json::json!({"ok": false, "error": e.to_string()}).to_string();
                return env
                    .new_string(json)
                    .map(|s| s.into_raw())
                    .unwrap_or(std::ptr::null_mut());
            }
        };

        let json = jni_catch(ai_panic_json(), || {
            let rt = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(e) => {
                    return serde_json::json!({"ok": false, "error": e.to_string()}).to_string()
                }
            };
            rt.block_on(async move {
                match resolve_ai_config_with_stored_key(&cfg_str, None) {
                    Ok(cfg) => match list_ai_models(&cfg).await {
                        Ok(models) => serde_json::json!({"ok": true, "models": models}).to_string(),
                        Err(e) => {
                            serde_json::json!({"ok": false, "error": e.to_string()}).to_string()
                        }
                    },
                    Err(e) => serde_json::json!({"ok": false, "error": e.to_string()}).to_string(),
                }
            })
        });

        env.new_string(json)
            .map(|s| s.into_raw())
            .unwrap_or(std::ptr::null_mut())
    })
}

#[no_mangle]
pub extern "system" fn Java_ru_zguard_app_ZGuardNative_aiTestConnection(
    mut env: JNIEnv,
    _class: JClass,
    cfg_json: JString,
) -> jstring {
    jni_catch(std::ptr::null_mut(), move || {
        let cfg_str: String = match env.get_string(&cfg_json) {
            Ok(s) => s.into(),
            Err(e) => {
                let json = serde_json::json!({"ok": false, "error": e.to_string()}).to_string();
                return env
                    .new_string(json)
                    .map(|s| s.into_raw())
                    .unwrap_or(std::ptr::null_mut());
            }
        };

        let json = jni_catch(ai_panic_json(), || {
            let rt = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(e) => {
                    return serde_json::json!({"ok": false, "error": e.to_string()}).to_string()
                }
            };
            rt.block_on(async move {
                match resolve_ai_config_with_stored_key(&cfg_str, None) {
                    Ok(cfg) => match test_ai_connection(&cfg).await {
                        Ok(reply) => serde_json::json!({"ok": true, "response": reply}).to_string(),
                        Err(e) => {
                            serde_json::json!({"ok": false, "error": e.to_string()}).to_string()
                        }
                    },
                    Err(e) => serde_json::json!({"ok": false, "error": e.to_string()}).to_string(),
                }
            })
        });

        env.new_string(json)
            .map(|s| s.into_raw())
            .unwrap_or(std::ptr::null_mut())
    })
}

#[no_mangle]
pub extern "system" fn Java_ru_zguard_app_ZGuardNative_aiResolveTail(
    mut env: JNIEnv,
    _class: JClass,
    cfg_json: JString,
    query: JString,
    data_dir: JString,
) -> jstring {
    jni_catch(std::ptr::null_mut(), move || {
        let cfg_str: String = match env.get_string(&cfg_json) {
            Ok(s) => s.into(),
            Err(e) => {
                let json = serde_json::json!({"ok": false, "error": e.to_string()}).to_string();
                return env
                    .new_string(json)
                    .map(|s| s.into_raw())
                    .unwrap_or(std::ptr::null_mut());
            }
        };
        let query_str: String = match env.get_string(&query) {
            Ok(s) => s.into(),
            Err(e) => {
                let json = serde_json::json!({"ok": false, "error": e.to_string()}).to_string();
                return env
                    .new_string(json)
                    .map(|s| s.into_raw())
                    .unwrap_or(std::ptr::null_mut());
            }
        };
        let dir: String = match env.get_string(&data_dir) {
            Ok(s) => s.into(),
            Err(e) => {
                let json = serde_json::json!({"ok": false, "error": e.to_string()}).to_string();
                return env
                    .new_string(json)
                    .map(|s| s.into_raw())
                    .unwrap_or(std::ptr::null_mut());
            }
        };

        let json = jni_catch(ai_panic_json(), || {
            let base = list_dir_from(&dir);
            let lists = match ListStore::new(&base) {
                Ok(l) => l,
                Err(e) => {
                    return serde_json::json!({"ok": false, "error": e.to_string()}).to_string()
                }
            };
            let rt = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(e) => {
                    return serde_json::json!({"ok": false, "error": e.to_string()}).to_string()
                }
            };
            rt.block_on(async move {
                let snap = lists.snapshot();
                let vpn_domains: Vec<String> = snap.vpn.iter().map(|s| s.to_string()).collect();
                let direct_domains: Vec<String> =
                    snap.direct.iter().map(|s| s.to_string()).collect();

                match resolve_ai_config_with_stored_key(&cfg_str, Some(&dir)) {
                    Ok(cfg) => {
                        match resolve_tail(&cfg, &query_str, &vpn_domains, &direct_domains).await {
                            Ok(res) => {
                                let (action, action_domains) =
                                    match res.verdict.trim().to_ascii_lowercase().as_str() {
                                        "vpn" | "dpi" => ("vpn", res.safe_dependencies.clone()),
                                        _ => ("junk", Vec::new()),
                                    };
                                serde_json::json!({
                                    "ok": true,
                                    "service": res.service,
                                    "verdict": res.verdict,
                                    "domains": action_domains,
                                    "action": action,
                                    "safe_dependencies": res.safe_dependencies,
                                    "blocked_root_cdns": res.blocked_root_cdns,
                                    "reason": res.reason,
                                })
                                .to_string()
                            }
                            Err(e) => {
                                serde_json::json!({"ok": false, "error": e.to_string()}).to_string()
                            }
                        }
                    }
                    Err(e) => serde_json::json!({"ok": false, "error": e.to_string()}).to_string(),
                }
            })
        });

        env.new_string(json)
            .map(|s| s.into_raw())
            .unwrap_or(std::ptr::null_mut())
    })
}

fn parse_android_diag_snapshot(diag_str: &str) -> Result<NetworkDiagSnapshot> {
    if let Ok(snap) = serde_json::from_str::<NetworkDiagSnapshot>(diag_str) {
        return Ok(snap);
    }
    let v: serde_json::Value = serde_json::from_str(diag_str).context("parse diagJson JSON")?;
    let state = v.get("state").and_then(|x| x.as_str()).unwrap_or("unknown");
    let ping_ms = v.get("pingMs").and_then(|x| x.as_i64()).unwrap_or(-1);
    let rx_bytes = v.get("rxBytes").and_then(|x| x.as_u64()).unwrap_or(0);
    let tx_bytes = v.get("txBytes").and_then(|x| x.as_u64()).unwrap_or(0);
    let fake_ip = v.get("fakeIpCount").and_then(|x| x.as_u64()).unwrap_or(0);
    let vpn_cnt = v.get("vpnDomains").and_then(|x| x.as_u64()).unwrap_or(0);
    let direct_cnt = v.get("directDomains").and_then(|x| x.as_u64()).unwrap_or(0);
    let auto_cnt = v.get("autoDomains").and_then(|x| x.as_u64()).unwrap_or(0);
    let transport = v
        .get("transport")
        .and_then(|x| x.as_str())
        .unwrap_or("icmp_cgnat")
        .to_string();
    let routing_mode = v
        .get("routingMode")
        .and_then(|x| x.as_str())
        .unwrap_or("electrovelik");
    let raw_logs = v.get("logs").and_then(|x| x.as_str()).unwrap_or("");
    let redacted_logs = DpiTelemetryLog::redact_secrets(raw_logs);
    let summary_header = format!(
        "android state={state} routing={routing_mode} rx={rx_bytes} tx={tx_bytes} fake_ip={fake_ip} domains(vpn={vpn_cnt},direct={direct_cnt},auto={auto_cnt})\n"
    );
    Ok(NetworkDiagSnapshot {
        adapters: vec![AdapterInfo {
            name: "Android VpnService (tun0)".to_string(),
            ip: "10.66.66.x".to_string(),
            gateway: Some("10.66.66.1".to_string()),
            mtu: 1280,
            dns_servers: vec!["10.66.66.254".to_string()],
        }],
        conflicting_tuns: Vec::new(),
        dns_bind: DnsBindInfo {
            port: 53,
            success: state == "connected",
            error: None,
        },
        ping_10_66_66_1: PingInfo {
            rtt_ms: (ping_ms >= 0).then_some(ping_ms as u64),
            success: ping_ms >= 0 && state == "connected",
        },
        transport,
        alt_port: 0,
        log_tail: format!("{summary_header}{redacted_logs}"),
    })
}

#[no_mangle]
pub extern "system" fn Java_ru_zguard_app_ZGuardNative_aiDiagnose(
    mut env: JNIEnv,
    _class: JClass,
    cfg_json: JString,
    diag_json: JString,
) -> jstring {
    jni_catch(std::ptr::null_mut(), move || {
        let cfg_str: String = match env.get_string(&cfg_json) {
            Ok(s) => s.into(),
            Err(e) => {
                let json = serde_json::json!({"ok": false, "error": e.to_string()}).to_string();
                return env
                    .new_string(json)
                    .map(|s| s.into_raw())
                    .unwrap_or(std::ptr::null_mut());
            }
        };
        let diag_str: String = match env.get_string(&diag_json) {
            Ok(s) => s.into(),
            Err(e) => {
                let json = serde_json::json!({"ok": false, "error": e.to_string()}).to_string();
                return env
                    .new_string(json)
                    .map(|s| s.into_raw())
                    .unwrap_or(std::ptr::null_mut());
            }
        };

        let json = jni_catch(ai_panic_json(), || {
            let rt = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(e) => {
                    return serde_json::json!({"ok": false, "error": e.to_string()}).to_string()
                }
            };
            rt.block_on(async move {
                let snapshot: NetworkDiagSnapshot = match parse_android_diag_snapshot(&diag_str) {
                    Ok(s) => s,
                    Err(e) => {
                        return serde_json::json!({
                            "ok": false,
                            "error": format!("parse diagJson: {e}")
                        })
                        .to_string();
                    }
                };

                match resolve_ai_config_with_stored_key(&cfg_str, None) {
                    Ok(cfg) => match diagnose_network(&cfg, &snapshot).await {
                        Ok(res) => {
                            let severity = res.severity.trim().to_ascii_lowercase();
                            let severity = match severity.as_str() {
                                "ok" => "low",
                                "warn" => "medium",
                                "error" => "high",
                                other => other,
                            };
                            serde_json::json!({
                                "ok": true,
                                "severity": severity,
                                "summary": res.summary,
                                "explanation": res.summary,
                                "root_cause": res.root_cause.unwrap_or_default(),
                                "actions": res.actions,
                            })
                            .to_string()
                        }
                        Err(e) => {
                            serde_json::json!({"ok": false, "error": e.to_string()}).to_string()
                        }
                    },
                    Err(e) => serde_json::json!({"ok": false, "error": e.to_string()}).to_string(),
                }
            })
        });

        env.new_string(json)
            .map(|s| s.into_raw())
            .unwrap_or(std::ptr::null_mut())
    })
}
