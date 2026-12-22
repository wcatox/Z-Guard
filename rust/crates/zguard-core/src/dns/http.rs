//! Minimal, hardened HTTP/1.1 client used for DoH, panel list sync, and AI APIs.
//!
//! Deliberately minimal: one request per connection, `Content-Length`,
//! chunked transfer encoding and EOF-delimited bodies. Every line, header block,
//! chunk header, trailer block, and body is strictly bounded before allocation.

use std::collections::HashMap;

use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
};

const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_CHUNK_LINE_BYTES: usize = 4 * 1024;
const MAX_TRAILER_BYTES: usize = 8 * 1024;
const MAX_INITIAL_ALLOC: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

#[derive(Debug, thiserror::Error)]
pub enum HttpError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("http protocol error: {0}")]
    Protocol(&'static str),
    #[error("http body exceeds limit")]
    TooLarge,
    #[error("http status {0}")]
    Status(u16),
}

fn has_ctl(value: &str) -> bool {
    value.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
}

/// Send one HTTP/1.1 request with custom headers and read the bounded response body.
pub async fn request_with_headers<S>(
    stream: &mut S,
    method: &str,
    path: &str,
    host: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
    max_body: usize,
) -> Result<HttpResponse, HttpError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if method.is_empty()
        || path.is_empty()
        || host.is_empty()
        || has_ctl(method)
        || has_ctl(path)
        || has_ctl(host)
        || method.bytes().any(|b| b.is_ascii_whitespace())
        || path.bytes().any(|b| b.is_ascii_whitespace())
    {
        return Err(HttpError::Protocol("invalid request line or host"));
    }

    let mut has_user_agent = false;
    let mut has_content_length = false;
    let mut has_connection = false;
    for (k, v) in extra_headers {
        if k.is_empty()
            || has_ctl(k)
            || has_ctl(v)
            || k.bytes().any(|b| b.is_ascii_whitespace() || b == b':')
        {
            return Err(HttpError::Protocol("invalid request header"));
        }
        if k.eq_ignore_ascii_case("user-agent") {
            has_user_agent = true;
        } else if k.eq_ignore_ascii_case("content-length") {
            has_content_length = true;
        } else if k.eq_ignore_ascii_case("connection") {
            has_connection = true;
        }
    }

    let mut head = format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\n");
    if !has_user_agent {
        head.push_str("User-Agent: zguard/0.1\r\n");
    }
    for (k, v) in extra_headers {
        head.push_str(k);
        head.push_str(": ");
        head.push_str(v);
        head.push_str("\r\n");
    }
    if !has_content_length && (method == "POST" || !body.is_empty()) {
        head.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    if !has_connection {
        head.push_str("Connection: close\r\n");
    }
    head.push_str("\r\n");

    stream.write_all(head.as_bytes()).await?;
    if !body.is_empty() {
        stream.write_all(body).await?;
    }
    stream.flush().await?;

    read_response(stream, max_body).await
}

/// Send one HTTP request and read the response body.
#[allow(clippy::too_many_arguments)]
pub async fn request<S>(
    stream: &mut S,
    method: &str,
    path: &str,
    host: &str,
    content_type: Option<&str>,
    accept: Option<&str>,
    body: &[u8],
    max_body: usize,
) -> Result<HttpResponse, HttpError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut headers = Vec::with_capacity(2);
    if let Some(accept) = accept {
        headers.push(("Accept", accept));
    }
    if let Some(content_type) = content_type {
        headers.push(("Content-Type", content_type));
    }
    request_with_headers(stream, method, path, host, &headers, body, max_body).await
}

async fn read_response<S>(stream: &mut S, max_body: usize) -> Result<HttpResponse, HttpError>
where
    S: AsyncRead + Unpin,
{
    let mut reader = BufReader::new(stream);
    let mut header_bytes = 0usize;

    let mut line = String::new();
    read_header_line(&mut reader, &mut line, &mut header_bytes).await?;
    let status = parse_status(&line)?;

    let mut headers: HashMap<String, String> = HashMap::new();
    loop {
        line.clear();
        read_header_line(&mut reader, &mut line, &mut header_bytes).await?;
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((name, value)) = trimmed.split_once(':') {
            headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_string());
        }
    }

    let chunked = headers
        .get("transfer-encoding")
        .map(|v| v.to_ascii_lowercase().contains("chunked"))
        .unwrap_or(false);

    let body = if chunked {
        read_chunked(&mut reader, max_body).await?
    } else if let Some(length) = headers.get("content-length") {
        let length: usize = length
            .parse()
            .map_err(|_| HttpError::Protocol("bad content-length"))?;
        if length > max_body {
            return Err(HttpError::TooLarge);
        }
        read_exact_incremental(&mut reader, length).await?
    } else {
        read_to_end_limited(&mut reader, max_body).await?
    };

    Ok(HttpResponse { status, body })
}

fn parse_status(line: &str) -> Result<u16, HttpError> {
    let mut parts = line.split_whitespace();
    let version = parts.next().unwrap_or("");
    if !version.starts_with("HTTP/") {
        return Err(HttpError::Protocol("bad status line"));
    }
    parts
        .next()
        .ok_or(HttpError::Protocol("missing status code"))?
        .parse()
        .map_err(|_| HttpError::Protocol("bad status code"))
}

/// Read a single LF-terminated line while strictly enforcing `max_bytes` before allocation.
async fn read_line_bounded<R>(
    reader: &mut R,
    line: &mut String,
    max_bytes: usize,
) -> Result<usize, HttpError>
where
    R: AsyncBufRead + Unpin,
{
    line.clear();
    let mut raw = Vec::new();
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            if raw.is_empty() {
                return Err(HttpError::Protocol("unexpected eof"));
            }
            break;
        }
        if let Some(nl_pos) = available.iter().position(|&b| b == b'\n') {
            let take = nl_pos + 1;
            if raw.len().saturating_add(take) > max_bytes {
                return Err(HttpError::TooLarge);
            }
            raw.extend_from_slice(&available[..take]);
            reader.consume(take);
            break;
        }
        let take = available.len();
        if raw.len().saturating_add(take) > max_bytes {
            return Err(HttpError::TooLarge);
        }
        raw.extend_from_slice(available);
        reader.consume(take);
    }
    let len = raw.len();
    *line = String::from_utf8_lossy(&raw).into_owned();
    Ok(len)
}

async fn read_header_line<R>(
    reader: &mut R,
    line: &mut String,
    header_bytes: &mut usize,
) -> Result<(), HttpError>
where
    R: AsyncBufRead + Unpin,
{
    let remaining = MAX_HEADER_BYTES.saturating_sub(*header_bytes);
    if remaining == 0 {
        return Err(HttpError::TooLarge);
    }
    let read = read_line_bounded(reader, line, remaining).await?;
    *header_bytes = header_bytes.saturating_add(read);
    Ok(())
}

async fn read_exact_incremental<R>(reader: &mut R, length: usize) -> Result<Vec<u8>, HttpError>
where
    R: AsyncRead + Unpin,
{
    let mut body = Vec::with_capacity(length.min(MAX_INITIAL_ALLOC));
    let mut buf = [0u8; 8192];
    let mut left = length;
    while left > 0 {
        let want = left.min(buf.len());
        let n = reader.read(&mut buf[..want]).await?;
        if n == 0 {
            return Err(HttpError::Protocol("unexpected eof in body"));
        }
        body.extend_from_slice(&buf[..n]);
        left -= n;
    }
    Ok(body)
}

async fn read_chunked<R>(reader: &mut R, max_body: usize) -> Result<Vec<u8>, HttpError>
where
    R: AsyncBufRead + Unpin,
{
    let mut body = Vec::new();
    let mut scratch = [0u8; 8192];
    let mut line = String::new();
    loop {
        match read_line_bounded(reader, &mut line, MAX_CHUNK_LINE_BYTES).await {
            Ok(_) => {}
            Err(HttpError::Protocol("unexpected eof")) => {
                return Err(HttpError::Protocol("unexpected eof in chunk size"));
            }
            Err(err) => return Err(err),
        }
        let size_text = line.trim().split(';').next().unwrap_or("");
        let size = usize::from_str_radix(size_text, 16)
            .map_err(|_| HttpError::Protocol("bad chunk size"))?;
        if size == 0 {
            // Consume optional trailers with a strict total byte cap.
            let mut trailer_bytes = 0usize;
            loop {
                let remaining = MAX_TRAILER_BYTES.saturating_sub(trailer_bytes);
                if remaining == 0 {
                    return Err(HttpError::TooLarge);
                }
                match read_line_bounded(reader, &mut line, remaining).await {
                    Ok(read) => {
                        trailer_bytes = trailer_bytes.saturating_add(read);
                        if line.trim().is_empty() {
                            break;
                        }
                    }
                    Err(HttpError::Protocol("unexpected eof")) => break,
                    Err(err) => return Err(err),
                }
            }
            break;
        }
        let remaining = max_body.saturating_sub(body.len());
        if size > remaining {
            return Err(HttpError::TooLarge);
        }
        let mut left = size;
        while left > 0 {
            let want = left.min(scratch.len());
            let n = reader.read(&mut scratch[..want]).await?;
            if n == 0 {
                return Err(HttpError::Protocol("unexpected eof in chunk"));
            }
            body.extend_from_slice(&scratch[..n]);
            left -= n;
        }

        let mut crlf = [0u8; 2];
        reader.read_exact(&mut crlf).await?;
        if &crlf != b"\r\n" {
            return Err(HttpError::Protocol("bad chunk terminator"));
        }
    }
    Ok(body)
}

async fn read_to_end_limited<R>(reader: &mut R, max_body: usize) -> Result<Vec<u8>, HttpError>
where
    R: AsyncRead + Unpin,
{
    let mut body = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        if body.len().saturating_add(n) > max_body {
            return Err(HttpError::TooLarge);
        }
        body.extend_from_slice(&buf[..n]);
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{duplex, AsyncReadExt};

    async fn serve_once(response: Vec<u8>) -> tokio::io::DuplexStream {
        let (client, mut server) = duplex(16 * 1024);
        tokio::spawn(async move {
            let mut scratch = [0u8; 1024];
            let _ = server.read(&mut scratch).await;
            let _ = server.write_all(&response).await;
            let _ = server.shutdown().await;
        });
        client
    }

    #[tokio::test]
    async fn reads_content_length_body() {
        let mut client = serve_once(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 4\r\n\r\nbody"
                .to_vec(),
        )
        .await;

        let resp = request(
            &mut client,
            "GET",
            "/x",
            "10.66.66.1:8080",
            None,
            None,
            b"",
            1024,
        )
        .await
        .unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, b"body");
    }

    #[tokio::test]
    async fn reads_chunked_body() {
        let mut client = serve_once(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nbody\r\n0\r\n\r\n".to_vec(),
        )
        .await;

        let resp = request(
            &mut client,
            "POST",
            "/dns-query",
            "dns.example",
            Some("application/dns-message"),
            Some("application/dns-message"),
            b"\x00\x01",
            1024,
        )
        .await
        .unwrap();
        assert_eq!(resp.body, b"body");
    }

    #[tokio::test]
    async fn reads_eof_delimited_body() {
        let mut client = serve_once(b"HTTP/1.1 200 OK\r\n\r\nuntil-eof".to_vec()).await;
        let resp = request(&mut client, "GET", "/", "example", None, None, b"", 1024)
            .await
            .unwrap();
        assert_eq!(resp.body, b"until-eof");
    }

    #[tokio::test]
    async fn rejects_bad_status_and_large_body() {
        let mut client = serve_once(b"NOT-HTTP\r\n\r\n".to_vec()).await;
        assert!(matches!(
            request(&mut client, "GET", "/", "h", None, None, b"", 1024).await,
            Err(HttpError::Protocol(_))
        ));

        let mut client =
            serve_once(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n0123456789".to_vec()).await;
        assert!(matches!(
            request(&mut client, "GET", "/", "h", None, None, b"", 4).await,
            Err(HttpError::TooLarge)
        ));
    }

    #[tokio::test]
    async fn rejects_huge_chunk_header_without_allocating() {
        let huge_chunk =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nFFFFFFFF\r\n".to_vec();
        let mut client = serve_once(huge_chunk).await;
        let result = request(&mut client, "GET", "/", "h", None, None, b"", 1024).await;
        assert!(matches!(result, Err(HttpError::TooLarge)));
    }

    #[tokio::test]
    async fn rejects_unbounded_header_line_without_newline() {
        let mut payload = b"HTTP/1.1 200 OK\r\nX-Spam: ".to_vec();
        payload.extend(std::iter::repeat_n(b'A', MAX_HEADER_BYTES + 1024));
        let mut client = serve_once(payload).await;
        let result = request(&mut client, "GET", "/", "h", None, None, b"", 1024).await;
        assert!(matches!(result, Err(HttpError::TooLarge)));
    }

    #[tokio::test]
    async fn rejects_oversized_chunk_trailers() {
        let mut payload = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n".to_vec();
        for _ in 0..400 {
            payload.extend_from_slice(b"X-Trailer: 0123456789abcdef0123456789abcdef\r\n");
        }
        payload.extend_from_slice(b"\r\n");
        let mut client = serve_once(payload).await;
        let result = request(&mut client, "GET", "/", "h", None, None, b"", 1024).await;
        assert!(matches!(result, Err(HttpError::TooLarge)));
    }

    #[tokio::test]
    async fn rejects_crlf_injection_in_request() {
        let (mut client, _server) = duplex(1024);
        let res = request(
            &mut client,
            "GET",
            "/ok\r\nEvil: 1",
            "example.com",
            None,
            None,
            b"",
            1024,
        )
        .await;
        assert!(matches!(res, Err(HttpError::Protocol(_))));
    }
}
