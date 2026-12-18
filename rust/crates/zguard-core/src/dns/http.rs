//! Tiny HTTP/1.1 client used for DoH and panel list sync.
//!
//! Deliberately minimal: one request per connection, `Content-Length`,
//! chunked transfer encoding and EOF-delimited bodies. No redirects, no
//! compression, no HTTP/2. This is enough for the Go panel and public DoH
//! endpoints, and avoids pulling in a full HTTP stack.

use std::collections::HashMap;

use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
};

const MAX_HEADER_BYTES: usize = 64 * 1024;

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
    let mut head = format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\n");
    head.push_str("User-Agent: zguard/0.1\r\n");
    if let Some(accept) = accept {
        head.push_str(&format!("Accept: {accept}\r\n"));
    }
    if let Some(content_type) = content_type {
        head.push_str(&format!("Content-Type: {content_type}\r\n"));
    }
    if method == "POST" || !body.is_empty() {
        head.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    head.push_str("Connection: close\r\n\r\n");

    stream.write_all(head.as_bytes()).await?;
    if !body.is_empty() {
        stream.write_all(body).await?;
    }
    stream.flush().await?;

    read_response(stream, max_body).await
}

async fn read_response<S>(stream: &mut S, max_body: usize) -> Result<HttpResponse, HttpError>
where
    S: AsyncRead + Unpin,
{
    let mut reader = BufReader::new(stream);
    let mut header_bytes = 0usize;

    let mut line = String::new();
    read_line_limited(&mut reader, &mut line, &mut header_bytes).await?;
    let status = parse_status(&line)?;

    let mut headers: HashMap<String, String> = HashMap::new();
    loop {
        line.clear();
        read_line_limited(&mut reader, &mut line, &mut header_bytes).await?;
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
        let mut body = vec![0u8; length];
        reader.read_exact(&mut body).await?;
        body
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

async fn read_line_limited<R>(
    reader: &mut R,
    line: &mut String,
    header_bytes: &mut usize,
) -> Result<(), HttpError>
where
    R: AsyncBufRead + Unpin,
{
    line.clear();
    let read = reader.read_line(line).await?;
    if read == 0 {
        return Err(HttpError::Protocol("unexpected eof"));
    }
    *header_bytes = header_bytes.saturating_add(read);
    if *header_bytes > MAX_HEADER_BYTES {
        return Err(HttpError::TooLarge);
    }
    Ok(())
}

async fn read_chunked<R>(reader: &mut R, max_body: usize) -> Result<Vec<u8>, HttpError>
where
    R: AsyncBufRead + Unpin,
{
    let mut body = Vec::new();
    loop {
        let mut line = String::new();
        let read = reader.read_line(&mut line).await?;
        if read == 0 {
            return Err(HttpError::Protocol("unexpected eof in chunk size"));
        }
        let size_text = line.trim().split(';').next().unwrap_or("");
        let size = usize::from_str_radix(size_text, 16)
            .map_err(|_| HttpError::Protocol("bad chunk size"))?;
        if size == 0 {
            // Consume optional trailers.
            loop {
                let mut trailer = String::new();
                let read = reader.read_line(&mut trailer).await?;
                if read == 0 || trailer.trim().is_empty() {
                    break;
                }
            }
            break;
        }
        let remaining = max_body.saturating_sub(body.len());
        if size > remaining {
            return Err(HttpError::TooLarge);
        }
        let mut chunk = vec![0u8; size];
        reader.read_exact(&mut chunk).await?;
        body.extend_from_slice(&chunk);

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

    async fn serve_once(response: &'static [u8]) -> tokio::io::DuplexStream {
        let (client, mut server) = duplex(8192);
        tokio::spawn(async move {
            let mut scratch = [0u8; 1024];
            let _ = server.read(&mut scratch).await;
            server.write_all(response).await.unwrap();
            server.shutdown().await.unwrap();
        });
        client
    }

    #[tokio::test]
    async fn reads_content_length_body() {
        let mut client = serve_once(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 4\r\n\r\nbody",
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
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nbody\r\n0\r\n\r\n",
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
        let mut client = serve_once(b"HTTP/1.1 200 OK\r\n\r\nuntil-eof").await;
        let resp = request(&mut client, "GET", "/", "example", None, None, b"", 1024)
            .await
            .unwrap();
        assert_eq!(resp.body, b"until-eof");
    }

    #[tokio::test]
    async fn rejects_bad_status_and_large_body() {
        let mut client = serve_once(b"NOT-HTTP\r\n\r\n").await;
        assert!(matches!(
            request(&mut client, "GET", "/", "h", None, None, b"", 1024).await,
            Err(HttpError::Protocol(_))
        ));

        let mut client =
            serve_once(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n0123456789").await;
        assert!(matches!(
            request(&mut client, "GET", "/", "h", None, None, b"", 4).await,
            Err(HttpError::TooLarge)
        ));
    }

    #[tokio::test]
    async fn rejects_huge_chunk_header_without_allocating() {
        let huge_chunk = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nFFFFFFFF\r\n";
        let mut client = serve_once(huge_chunk).await;
        let result = request(&mut client, "GET", "/", "h", None, None, b"", 1024).await;
        assert!(matches!(result, Err(HttpError::TooLarge)));
    }
}
