//! The HTTP client every scenario step drives the consumer with.
//!
//! Observes the status code, parsed headers and exact body bytes without
//! automatic decompression, redirect following or canceled-request retries.
//! This is not a raw-wire recorder: Hyper parses framing, header names are
//! lowercased, different names may be regrouped, and non-UTF-8 header values
//! use replacement characters in the string representation. Header assertions
//! operate on that representation; body equality remains byte-exact.

use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::{Method, Request};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;

/// The most a consumer's response body may be before radis-check gives up
/// on it and fails the step, rather than buffering without limit.
///
/// No scenario in this suite programs a body anywhere near this size — it
/// exists so an adversarial or badly misbehaving consumer answering with a
/// huge or endless body cannot turn one scenario into an unbounded memory
/// allocation (CHECK-01).
pub const MAX_RESPONSE_BODY_BYTES: usize = 8 * 1024 * 1024;

/// One response, flattened into the shape assertions are written against.
#[derive(Debug, Clone)]
pub struct HttpResponse {
    /// Status code.
    pub status: u16,
    /// Parsed header values with lowercased names. Repeated values retain
    /// their order within one name; order across names is not wire order.
    /// Non-UTF-8 bytes are replaced for this string-based representation.
    pub headers: Vec<(String, String)>,
    /// Exact response bytes. Decode only for display or an explicit text
    /// assertion; replacement characters must never change body equality.
    pub body: Bytes,
}

impl HttpResponse {
    /// Every value sent for `name`, joined with `", "` (RFC 9110 §5.3), or
    /// `None` when the field is absent.
    #[must_use]
    pub fn header(&self, name: &str) -> Option<String> {
        let name = name.to_ascii_lowercase();
        let values: Vec<&str> = self
            .headers
            .iter()
            .filter(|(k, _)| *k == name)
            .map(|(_, v)| v.as_str())
            .collect();
        (!values.is_empty()).then(|| values.join(", "))
    }

    /// `name: value` lines for the fields a report should quote as evidence.
    #[must_use]
    pub fn header_lines(&self, names: &[&str]) -> Vec<String> {
        names
            .iter()
            .filter_map(|name| {
                self.header(name)
                    .map(|value| format!("{}: {value}", name.to_ascii_lowercase()))
            })
            .collect()
    }
}

/// A connection-pooling HTTP/1.1 client with a hard per-request timeout.
#[derive(Clone)]
pub struct HttpClient {
    inner: Client<HttpConnector, Full<Bytes>>,
    timeout: Duration,
}

impl HttpClient {
    /// Build a client that fails any request taking longer than `timeout`.
    #[must_use]
    pub fn new(timeout: Duration) -> Self {
        let mut connector = HttpConnector::new();
        connector.set_nodelay(true);
        HttpClient {
            inner: Client::builder(TokioExecutor::new())
                .retry_canceled_requests(false)
                .build(connector),
            timeout,
        }
    }

    /// Send one request and read the whole response.
    ///
    /// The timeout given to [`HttpClient::new`] is a single end-to-end
    /// deadline for the *entire* exchange — connecting, sending the
    /// request, receiving the response headers, and reading the complete
    /// response body (CHECK-01). A consumer that answers headers promptly
    /// and then stalls partway through the body cannot outlast this
    /// deadline: earlier, only header receipt was timed and `.collect()`
    /// on the body ran unbounded afterward, so a stalling body could hang
    /// a scenario — and the runner — indefinitely. The response body is
    /// also capped at [`MAX_RESPONSE_BODY_BYTES`], so an oversized body
    /// fails the request instead of being buffered without limit.
    ///
    /// # Errors
    ///
    /// Returns a human-readable message when the request could not be
    /// built, the consumer could not be reached, the response body
    /// exceeded [`MAX_RESPONSE_BODY_BYTES`], or the end-to-end timeout
    /// expired — all of which are scenario failures with evidence, not
    /// runner panics.
    pub async fn send(
        &self,
        method: &str,
        url: &str,
        headers: &[(String, String)],
        body: Option<&str>,
    ) -> Result<HttpResponse, String> {
        let method = Method::from_bytes(method.as_bytes())
            .map_err(|e| format!("{method:?} is not a valid HTTP method: {e}"))?;
        let mut request = Request::builder().method(method).uri(url);
        for (name, value) in headers {
            request = request.header(name, value);
        }
        let request = request
            .body(Full::new(Bytes::from(body.unwrap_or_default().to_string())))
            .map_err(|e| format!("could not build the request for {url}: {e}"))?;

        let exchange = async {
            let response = self
                .inner
                .request(request)
                .await
                .map_err(|e| format!("request to {url} failed: {e}"))?;

            let status = response.status().as_u16();
            let headers: Vec<(String, String)> = response
                .headers()
                .iter()
                .map(|(name, value)| {
                    (
                        name.as_str().to_ascii_lowercase(),
                        String::from_utf8_lossy(value.as_bytes()).into_owned(),
                    )
                })
                .collect();
            let body = Limited::new(response.into_body(), MAX_RESPONSE_BODY_BYTES)
                .collect()
                .await
                .map_err(|e| {
                    format!(
                        "could not read the body from {url} (it may have exceeded the \
                         {MAX_RESPONSE_BODY_BYTES}-byte limit): {e}"
                    )
                })?
                .to_bytes();

            Ok::<HttpResponse, String>(HttpResponse {
                status,
                headers,
                body,
            })
        };

        tokio::time::timeout(self.timeout, exchange)
            .await
            .map_err(|_| format!("no response from {url} within {:?}", self.timeout))?
    }

    /// `GET url`, with no extra request headers.
    ///
    /// # Errors
    ///
    /// As [`HttpClient::send`].
    pub async fn get(&self, url: &str) -> Result<HttpResponse, String> {
        self.send("GET", url, &[], None).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    /// Bind a loopback listener and hand back its URL base.
    async fn fake_server() -> (TcpListener, String) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        (listener, format!("http://{addr}"))
    }

    /// CHECK-01: a consumer that answers headers promptly and then never
    /// sends the rest of a declared-length body must not hang the request
    /// past the client's timeout. Before this fix, only header receipt was
    /// timed and `.collect()` on the body ran unbounded afterward.
    #[tokio::test]
    async fn a_stalled_body_does_not_outlive_the_end_to_end_timeout() {
        let (listener, url) = fake_server().await;
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            // Declare a body that will never fully arrive, then stop
            // writing without closing the connection.
            let _ = stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\n\
                      content-length: 1000000\r\n\
                      \r\n\
                      only-a-few-bytes",
                )
                .await;
            // Hold the connection open (and thus the client's read) far
            // longer than the client's timeout, without sending more body.
            tokio::time::sleep(Duration::from_secs(5)).await;
        });

        let client = HttpClient::new(Duration::from_millis(300));
        let started = Instant::now();
        let result = client.get(&url).await;
        let elapsed = started.elapsed();

        assert!(result.is_err(), "a stalled body must fail, not hang");
        assert!(
            result.unwrap_err().contains("within"),
            "the failure should name the timeout"
        );
        assert!(
            elapsed < Duration::from_secs(2),
            "the request took {elapsed:?}, far more than the 300ms timeout \
             — the body read is not covered by the end-to-end deadline"
        );
    }

    /// CHECK-01: a response body over [`MAX_RESPONSE_BODY_BYTES`] fails the
    /// request instead of being buffered without limit. The fake server
    /// only has to send `limit + margin` bytes — `Limited` aborts as soon
    /// as the cap is crossed — so this stays fast even though the cap is
    /// several megabytes.
    #[tokio::test]
    async fn an_oversized_body_is_rejected_not_buffered() {
        let (listener, url) = fake_server().await;
        let oversized = MAX_RESPONSE_BODY_BYTES + 4096;
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let header = format!("HTTP/1.1 200 OK\r\ncontent-length: {oversized}\r\n\r\n");
            let _ = stream.write_all(header.as_bytes()).await;
            let _ = stream.write_all(&vec![b'x'; oversized]).await;
        });

        let client = HttpClient::new(Duration::from_secs(10));
        let started = Instant::now();
        let result = client.get(&url).await;
        let elapsed = started.elapsed();

        assert!(result.is_err(), "an oversized body must be rejected");
        let message = result.unwrap_err();
        assert!(
            message.contains("exceeded") || message.contains("limit"),
            "the failure should mention the body-size limit: {message}"
        );
        assert!(
            elapsed < Duration::from_secs(5),
            "the client should abort as soon as the cap is crossed, not after \
             reading the whole body: took {elapsed:?}"
        );
    }
}
