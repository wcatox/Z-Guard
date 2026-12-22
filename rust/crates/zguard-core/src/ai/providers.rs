use anyhow::{anyhow, bail, Result};
use zguard_proto::{AiConfig, AiProvider};

use super::http::{is_loopback_url, sanitize_http_error, validate_ai_base_url, AiHttpClient};

fn allows_empty_api_key(cfg: &AiConfig, allow_loopback_http: bool) -> bool {
    allow_loopback_http && cfg.provider == AiProvider::Custom && is_loopback_url(&cfg.base_url)
}

/// Build common headers for OpenAI-compatible providers.
fn openai_headers(api_key: &str, provider: AiProvider) -> Vec<(&'static str, String)> {
    let mut headers = Vec::with_capacity(4);
    let key = api_key.trim();
    if !key.is_empty() {
        headers.push(("Authorization", format!("Bearer {key}")));
    }
    headers.push(("Content-Type", "application/json".to_string()));
    if matches!(provider, AiProvider::OpenRouter) {
        headers.push((
            "HTTP-Referer",
            "https://github.com/wcatox/Z-Guard".to_string(),
        ));
        headers.push(("X-Title", "Z-Guard".to_string()));
    }
    headers
}

/// Build headers for Gemini.
fn gemini_headers(api_key: &str) -> Vec<(&'static str, String)> {
    vec![
        ("x-goog-api-key", api_key.trim().to_string()),
        ("Content-Type", "application/json".to_string()),
    ]
}

/// Build headers for Anthropic.
fn anthropic_headers(api_key: &str) -> Vec<(&'static str, String)> {
    vec![
        ("x-api-key", api_key.trim().to_string()),
        ("anthropic-version", "2023-06-01".to_string()),
        ("Content-Type", "application/json".to_string()),
    ]
}

/// Send a chat completion request to the configured provider.
pub(super) async fn chat_completion(
    client: &AiHttpClient,
    cfg: &AiConfig,
    system_prompt: &str,
    user_prompt: &str,
    allow_loopback_http: bool,
) -> Result<String> {
    if cfg.api_key.trim().is_empty() && !allows_empty_api_key(cfg, allow_loopback_http) {
        bail!("API key is empty");
    }
    let base_url = cfg.base_url.trim().trim_end_matches('/');
    let model = cfg.model.trim();
    let temperature = cfg.temperature;

    match cfg.provider {
        AiProvider::OpenRouter
        | AiProvider::Nvidia
        | AiProvider::OpenAi
        | AiProvider::Groq
        | AiProvider::DeepSeek
        | AiProvider::Custom => {
            let url = format!("{}/chat/completions", base_url);
            let headers = openai_headers(&cfg.api_key, cfg.provider);
            let body = serde_json::json!({
                "model": model,
                "messages": [
                    { "role": "system", "content": system_prompt },
                    { "role": "user", "content": user_prompt }
                ],
                "temperature": temperature,
                "max_tokens": 1400
            });
            let resp = client
                .request(
                    &url,
                    "POST",
                    &headers
                        .iter()
                        .map(|(k, v)| (*k, v.as_str()))
                        .collect::<Vec<_>>(),
                    Some(&serde_json::to_vec(&body)?),
                )
                .await?;
            if resp.status != 200 {
                return Err(sanitize_http_error(resp.status, &resp.body));
            }
            let json: serde_json::Value = serde_json::from_slice(&resp.body)?;
            let content = json["choices"][0]["message"]["content"]
                .as_str()
                .ok_or_else(|| anyhow!("missing content in response"))?;
            Ok(content.to_string())
        }
        AiProvider::Gemini => {
            let clean_model = model.trim().trim_start_matches("models/");
            if clean_model.is_empty() || clean_model.contains(['/', '?', '#', '\r', '\n']) {
                bail!("invalid Gemini model name");
            }
            let url = format!("{}/models/{}:generateContent", base_url, clean_model);
            let headers = gemini_headers(&cfg.api_key);
            let body = serde_json::json!({
                "systemInstruction": { "parts": [{ "text": system_prompt }] },
                "contents": [{ "role": "user", "parts": [{ "text": user_prompt }] }],
                "generationConfig": { "temperature": temperature, "maxOutputTokens": 1400 }
            });
            let resp = client
                .request(
                    &url,
                    "POST",
                    &headers
                        .iter()
                        .map(|(k, v)| (*k, v.as_str()))
                        .collect::<Vec<_>>(),
                    Some(&serde_json::to_vec(&body)?),
                )
                .await?;
            if resp.status != 200 {
                return Err(sanitize_http_error(resp.status, &resp.body));
            }
            let json: serde_json::Value = serde_json::from_slice(&resp.body)?;
            let content = json["candidates"][0]["content"]["parts"][0]["text"]
                .as_str()
                .ok_or_else(|| anyhow!("missing content in Gemini response"))?;
            Ok(content.to_string())
        }
        AiProvider::Anthropic => {
            let url = if base_url.is_empty() {
                "https://api.anthropic.com/v1/messages".to_string()
            } else {
                format!("{}/messages", base_url)
            };
            let headers = anthropic_headers(&cfg.api_key);
            let body = serde_json::json!({
                "model": model,
                "max_tokens": 1400,
                "temperature": temperature.clamp(0.0, 1.0),
                "system": system_prompt,
                "messages": [{ "role": "user", "content": user_prompt }]
            });
            let resp = client
                .request(
                    &url,
                    "POST",
                    &headers
                        .iter()
                        .map(|(k, v)| (*k, v.as_str()))
                        .collect::<Vec<_>>(),
                    Some(&serde_json::to_vec(&body)?),
                )
                .await?;
            if resp.status != 200 {
                return Err(sanitize_http_error(resp.status, &resp.body));
            }
            let json: serde_json::Value = serde_json::from_slice(&resp.body)?;
            let content = json["content"][0]["text"]
                .as_str()
                .ok_or_else(|| anyhow!("missing content in Anthropic response"))?;
            Ok(content.to_string())
        }
    }
}

async fn list_ai_models_inner(cfg: &AiConfig, allow_loopback_http: bool) -> Result<Vec<String>> {
    if cfg.api_key.trim().is_empty() && !allows_empty_api_key(cfg, allow_loopback_http) {
        bail!("API key is empty");
    }
    let client = AiHttpClient::new(allow_loopback_http)?;
    let base_url = cfg.base_url.trim().trim_end_matches('/');

    match cfg.provider {
        AiProvider::OpenRouter
        | AiProvider::Nvidia
        | AiProvider::OpenAi
        | AiProvider::Groq
        | AiProvider::DeepSeek
        | AiProvider::Custom => {
            let url = format!("{}/models", base_url);
            let headers = openai_headers(&cfg.api_key, cfg.provider);
            let resp = client
                .request(
                    &url,
                    "GET",
                    &headers
                        .iter()
                        .map(|(k, v)| (*k, v.as_str()))
                        .collect::<Vec<_>>(),
                    None,
                )
                .await?;
            if resp.status != 200 {
                return Err(sanitize_http_error(resp.status, &resp.body));
            }
            let json: serde_json::Value = serde_json::from_slice(&resp.body)?;
            let mut models = Vec::new();
            if let Some(data) = json["data"].as_array() {
                for item in data {
                    if let Some(id) = item["id"].as_str() {
                        models.push(id.to_string());
                    }
                }
            }
            Ok(models)
        }
        AiProvider::Gemini => {
            let url = format!("{}/models", base_url);
            let headers = gemini_headers(&cfg.api_key);
            let resp = client
                .request(
                    &url,
                    "GET",
                    &headers
                        .iter()
                        .map(|(k, v)| (*k, v.as_str()))
                        .collect::<Vec<_>>(),
                    None,
                )
                .await?;
            if resp.status != 200 {
                return Err(sanitize_http_error(resp.status, &resp.body));
            }
            let json: serde_json::Value = serde_json::from_slice(&resp.body)?;
            let mut models = Vec::new();
            if let Some(data) = json["models"].as_array() {
                for item in data {
                    if let Some(name) = item["name"].as_str() {
                        models.push(name.strip_prefix("models/").unwrap_or(name).to_string());
                    }
                }
            }
            Ok(models)
        }
        AiProvider::Anthropic => {
            if !allow_loopback_http && !base_url.is_empty() {
                validate_ai_base_url(base_url, false)?;
            }
            // Anthropic doesn't have a public models list endpoint
            Ok(cfg
                .provider
                .preset_models()
                .iter()
                .map(|s| s.to_string())
                .collect())
        }
    }
}

/// List available models from the configured provider (local client mode: loopback HTTP allowed).
pub async fn list_ai_models(cfg: &AiConfig) -> Result<Vec<String>> {
    list_ai_models_inner(cfg, true).await
}

/// List available models with strict SSRF protection (server mode: public HTTPS only).
pub async fn list_ai_models_strict(cfg: &AiConfig) -> Result<Vec<String>> {
    list_ai_models_inner(cfg, false).await
}

async fn test_ai_connection_inner(cfg: &AiConfig, allow_loopback_http: bool) -> Result<String> {
    if cfg.api_key.trim().is_empty() && !allows_empty_api_key(cfg, allow_loopback_http) {
        bail!("API key is empty");
    }
    let client = AiHttpClient::new(allow_loopback_http)?;
    let resp = chat_completion(
        &client,
        cfg,
        "Reply with exactly: OK",
        "ping",
        allow_loopback_http,
    )
    .await?;
    Ok(resp.trim().to_string())
}

/// Test AI connection with a simple prompt (local client mode: loopback HTTP allowed).
pub async fn test_ai_connection(cfg: &AiConfig) -> Result<String> {
    test_ai_connection_inner(cfg, true).await
}

/// Test AI connection with strict SSRF protection (server mode: public HTTPS only).
pub async fn test_ai_connection_strict(cfg: &AiConfig) -> Result<String> {
    test_ai_connection_inner(cfg, false).await
}
