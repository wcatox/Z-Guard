use std::net::SocketAddr;
use std::time::Duration;

use anyhow::Result;
use tokio::time::timeout;

use crate::log::LogBuffer;

use super::super::{query_tcp, query_udp};

const DNS_HEDGE_TIMEOUT_MS: u64 = 180;

/// Query primary DNS with hedge to fallback after DNS_HEDGE_TIMEOUT_MS (or immediately on fast error).
pub(super) async fn query_with_hedge(
    primary: SocketAddr,
    request: &[u8],
    is_tcp: bool,
    fallback: Option<SocketAddr>,
) -> Result<Vec<u8>> {
    let primary_fut = query_raw(primary, request, is_tcp);
    let Some(fallback) = fallback else {
        return primary_fut.await;
    };
    let hedge_timeout = Duration::from_millis(DNS_HEDGE_TIMEOUT_MS);
    tokio::pin!(primary_fut);

    match timeout(hedge_timeout, &mut primary_fut).await {
        Ok(Ok(resp)) if resp.len() >= 12 => return Ok(resp),
        Ok(_) => return query_raw(fallback, request, is_tcp).await,
        Err(_) => {}
    }

    let fallback_fut = query_raw(fallback, request, is_tcp);
    tokio::pin!(fallback_fut);
    tokio::select! {
        biased;
        res = &mut primary_fut => match res {
            Ok(resp) if resp.len() >= 12 => Ok(resp),
            _ => fallback_fut.await,
        },
        res = &mut fallback_fut => match res {
            Ok(resp) if resp.len() >= 12 => Ok(resp),
            _ => primary_fut.await,
        },
    }
}

/// Query multiple upstreams in parallel with hedging - returns first valid response.
pub(super) async fn query_hedged(
    logs: &LogBuffer,
    upstreams: &[SocketAddr],
    request: &[u8],
    is_tcp: bool,
) -> Result<Vec<u8>> {
    if upstreams.is_empty() {
        anyhow::bail!("no upstreams");
    }
    if upstreams.len() == 1 {
        return query_raw(upstreams[0], request, is_tcp).await;
    }

    let mut set = tokio::task::JoinSet::new();
    for (i, &upstream) in upstreams.iter().enumerate() {
        let req = request.to_vec();
        let delay = Duration::from_millis((i as u64) * DNS_HEDGE_TIMEOUT_MS);
        set.spawn(async move {
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            (i, query_raw(upstream, &req, is_tcp).await)
        });
    }

    while let Some(joined) = set.join_next().await {
        if let Ok((i, Ok(response))) = joined {
            if response.len() >= 12 {
                if i > 0 {
                    logs.log(format!(
                        "[DNS] hedged fallback to upstream #{} succeeded",
                        i + 1
                    ));
                }
                return Ok(response);
            }
        }
    }

    anyhow::bail!("all hedged upstreams failed")
}

async fn query_raw(server: SocketAddr, request: &[u8], is_tcp: bool) -> Result<Vec<u8>> {
    if is_tcp {
        query_tcp(server, request).await
    } else {
        query_udp(server, request).await
    }
}
