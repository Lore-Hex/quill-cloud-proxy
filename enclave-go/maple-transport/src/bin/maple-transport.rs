//! The encrypted adapter for Maple. A request is one bounded JSON object, its
//! answer a status line and then canonical SSE. A failure before the status
//! line writes one `{"error":"<reason>"}` line instead, from this file's fixed
//! vocabulary. No credentials in arguments or diagnostics.
//!
//! Without an argument it serves one request, from stdin to stdout, over a
//! session of its own, and its exit status says whether the answer is complete.
//!
//! With `--serve` it serves this gateway's requests, one per connection to the
//! Unix socket that it is given as stdin, all over one attested session. A
//! connection brings the length of the request (4 bytes, big-endian) and the
//! request; closing it ends the request. A complete answer ends with [`END`].
//! Runs inside the measured serving image, never on an untrusted parent host.
use bytes::Bytes;
use futures::StreamExt;
use http::Request;
use maple_sdk::{
    client::{InferenceSendBudget, TransportV2CacheNamespaceRoot},
    OpenSecretClient,
};
use serde_json::Value;
use std::future::Future;
use std::io::{Read, Write};
use std::os::fd::AsFd;
use std::process::ExitCode;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{unix::OwnedWriteHalf, UnixListener, UnixStream};
use tokio::sync::Mutex;
use tokio::time::{timeout, Duration};
#[cfg(test)]
use trustedrouter_maple_pilot::MODEL;
use trustedrouter_maple_pilot::{relay::Relay, serving_policy, ManagedModel, BACKEND};
use zeroize::Zeroizing;

const REQUEST_LIMIT: usize = 16 * 1024 * 1024;
type Result<T> = std::result::Result<T, &'static str>;

/// Ends a complete answer on a connection, where there is no exit status. JSON
/// escapes this byte, so no answer contains it.
const END: u8 = 0x04;

/// Where the answer to one request goes.
struct Answer<W> {
    out: W,
    /// Set once a status line may be out. After that the gateway reads a status
    /// and a stream, so a failure must not add a reason line to it.
    status_written: bool,
}

impl<W: AsyncWrite + Unpin> Answer<W> {
    fn new(out: W) -> Self {
        Self {
            out,
            status_written: false,
        }
    }

    async fn send(&mut self, bytes: &[u8]) -> Result<()> {
        self.out
            .write_all(bytes)
            .await
            .map_err(|_| "consumer_closed")?;
        self.out.flush().await.map_err(|_| "consumer_closed")
    }

    /// A status line, with Maple's error code when it is one of ERROR_CODES. The
    /// code is always a string from that table, never text from the response.
    async fn status(&mut self, status: u16, code: Option<&'static str>) -> Result<()> {
        // Set first: once any status byte may be out, no reason line may follow.
        self.status_written = true;
        self.send(status_line(status, code).as_bytes()).await
    }

    /// The reason line of a request that failed, unless a status line has
    /// started: then the answer just ends, incomplete.
    async fn failure(&mut self, reason: &str) -> Result<()> {
        if self.status_written {
            return Ok(());
        }
        self.send(failure_line(reason).as_bytes()).await
    }
}

fn status_line(status: u16, code: Option<&'static str>) -> String {
    match code {
        Some(code) => format!("{{\"status\":{status},\"code\":\"{code}\"}}\n"),
        None => format!("{{\"status\":{status}}}\n"),
    }
}

/// The error codes OpenSecret puts in an error response's `error.code` that
/// say why Maple refused the request (services/opensecret/src/main.rs,
/// `openai_error_code`). Its 403s are all account-side refusals that the
/// status alone cannot tell apart: billing denied API admission
/// (usage_limit_reached), the plan is free while Chat Completions is paid-only
/// (model_not_available_on_plan), and the rest. The parent's maple package
/// accepts exactly these keys; a Go test reads this list from this file.
const ERROR_CODES: &[&str] = &[
    "usage_limit_reached",
    "free_tier_token_limit_exceeded",
    "model_not_available_on_plan",
    "internal_account_required",
    "rate_limit_exceeded",
    "unsupported_value",
    "context_length_exceeded",
];

/// The ERROR_CODES entry an error body names, if any. Only the matching table
/// entry leaves this function; the body's own text never does.
fn error_code(body: &[u8]) -> Option<&'static str> {
    let value: Value = serde_json::from_slice(body).ok()?;
    let code = value
        .get("error")
        .and_then(|error| error.get("code"))
        .or_else(|| value.get("code"))
        .and_then(Value::as_str)?;
    ERROR_CODES.iter().copied().find(|known| *known == code)
}

/// The line the gateway reads when a request fails before any status. REASON
/// is always one of this file's fixed strings, never SDK or provider text.
fn failure_line(reason: &str) -> String {
    format!("{{\"error\":\"{reason}\"}}\n")
}

/// The fixed reason a request failed before Maple answered. A refused
/// attestation (an invalid Nitro document, or a PCR0 neither pinned nor in
/// Maple's signed history) is told apart: it is the one an operator acts on.
fn send_failure(error: &maple_sdk::Error) -> &'static str {
    match error {
        maple_sdk::Error::AttestationVerificationFailed(_) => "attestation_rejected",
        _ => "encrypted_request_failed",
    }
}

struct Input {
    model: ManagedModel,
    key: Zeroizing<String>,
    root: TransportV2CacheNamespaceRoot,
    body: Bytes,
}

fn decode(bytes: &[u8]) -> Result<Input> {
    let mut input: Value = serde_json::from_slice(bytes).map_err(|_| "invalid_request")?;
    let object = input.as_object_mut().ok_or("invalid_request")?;
    if object.len() != 3 {
        return Err("invalid_request_fields");
    }
    let key = match object.remove("api_key") {
        Some(Value::String(key)) if !key.trim().is_empty() && key.len() <= 8192 => {
            Zeroizing::new(key)
        }
        _ => return Err("invalid_credential"),
    };
    let root = match object.remove("cache_root") {
        Some(Value::String(root)) => {
            let root = Zeroizing::new(root);
            TransportV2CacheNamespaceRoot::from_base64(&root).map_err(|_| "invalid_cache_root")?
        }
        _ => return Err("invalid_cache_root"),
    };
    let mut body = object.remove("body").ok_or("missing_body")?;
    let body_object = body.as_object_mut().ok_or("invalid_body")?;
    let model = body_object
        .get("model")
        .and_then(Value::as_str)
        .and_then(ManagedModel::parse)
        .ok_or("unsupported_request")?;
    if body_object.get("stream").and_then(Value::as_bool) != Some(true)
        || body_object.get("n").is_some_and(|n| n.as_u64() != Some(1))
    {
        return Err("unsupported_request");
    }
    // The authorized workspace root is the sole cache authority. Never let a
    // caller-provided wire field bridge unrelated tenants' KV caches.
    for field in [
        "cache_salt",
        "cache_namespace_root",
        "prompt_cache_key",
        "prompt_cache_options",
        "prompt_cache_retention",
        "user",
    ] {
        body_object.remove(field);
    }
    body_object.insert(
        "stream_options".into(),
        serde_json::json!({"include_usage":true}),
    );
    let body = serde_json::to_vec(&body).map_err(|_| "encode_failed")?;
    Ok(Input {
        model,
        key,
        root,
        body: Bytes::from(body),
    })
}

/// The client that requests are sent with. It holds no credential and no cache
/// root: every request brings its own.
struct Maple {
    client: OpenSecretClient,
    /// How often a request may be sent. A second time only when Maple's marked
    /// answer says that it did not take the first: it knows the session no more.
    sends: usize,
    /// Held to open a session. The reason why the last try failed, if it did.
    opening: Mutex<Option<&'static str>>,
    /// How many tries to open a session have ended.
    tries: AtomicU64,
}

impl Maple {
    fn new(sends: usize) -> Result<Self> {
        let policy = serving_policy().map_err(|_| "invalid_policy")?;
        let client = OpenSecretClient::new_with_pcr0_trust_policy(BACKEND, policy)
            .map_err(|_| "client_initialization_failed")?;
        Ok(Self {
            client,
            sends,
            opening: Mutex::new(None),
            tries: AtomicU64::new(0),
        })
    }

    fn has_session(&self) -> bool {
        self.client.get_session_id().is_ok_and(|id| id.is_some())
    }

    /// Opens a session if there is none. Requests that wait for the same try
    /// share its failure: Maple's front limits how many an address may open.
    async fn ready(&self) -> Result<()> {
        once_for_all(
            &self.opening,
            &self.tries,
            || self.has_session(),
            || async {
                self.client
                    .perform_attestation_handshake()
                    .await
                    .map_err(|error| send_failure(&error))
            },
        )
        .await
    }

    async fn send(&self, input: Input) -> Result<maple_sdk::client::InferenceResponse> {
        self.ready().await?;
        let request = Request::builder()
            .method("POST")
            .uri("/v1/chat/completions")
            .header("content-type", "application/json")
            .header("accept", "text/event-stream")
            .body(input.body)
            .map_err(|_| "request_construction_failed")?;
        let budget = InferenceSendBudget::new(self.sends).map_err(|_| "invalid_send_budget")?;
        self.client
            .send_inference_request_with_api_key_and_cache_root(
                request,
                input.key.to_string(),
                &input.root,
                budget,
            )
            .await
            .map_err(|error| send_failure(&error))
    }

    async fn relay<W: AsyncWrite + Unpin>(&self, input: Input, to: &mut Answer<W>) -> Result<()> {
        let mut relay = Relay::for_model(input.model);
        let response = timeout(Duration::from_secs(120), self.send(input))
            .await
            .map_err(|_| "response_start_timeout")??;
        let status = response.status().as_u16();
        let mut body = response.into_body();
        if status != 200 {
            // Do not expose provider error bodies or trust a partial error response.
            // Only an allowlisted error code (error_code) is relayed.
            let mut error_body = Zeroizing::new(Vec::new());
            while let Some(chunk) = timeout(Duration::from_secs(30), body.next())
                .await
                .map_err(|_| "error_body_timeout")?
            {
                let chunk = chunk.map_err(|_| "encrypted_body_failed")?;
                if error_body.len() + chunk.len() > 64 * 1024 {
                    return Err("error_body_too_large");
                }
                error_body.extend_from_slice(&chunk);
            }
            return to.status(status, error_code(&error_body)).await;
        }
        to.status(200, None).await?;
        let mut frames = Vec::new();
        while let Some(chunk) = timeout(Duration::from_secs(90), body.next())
            .await
            .map_err(|_| "response_idle_timeout")?
        {
            let pushed = relay.push(&chunk.map_err(|_| "encrypted_body_failed")?, &mut frames);
            to.send(&frames).await?;
            frames.clear();
            pushed?;
        }
        relay.finish(&mut frames)?;
        to.send(&frames).await
    }
}

/// Runs OPEN unless READY, one caller at a time. Those that waited while another
/// caller's OPEN failed get that failure and do not run it again.
async fn once_for_all<F: Future<Output = Result<()>>>(
    opening: &Mutex<Option<&'static str>>,
    tries: &AtomicU64,
    ready: impl Fn() -> bool,
    open: impl FnOnce() -> F,
) -> Result<()> {
    if ready() {
        return Ok(());
    }
    let before = tries.load(Ordering::SeqCst);
    let mut failure = opening.lock().await;
    if ready() {
        return Ok(());
    }
    if tries.load(Ordering::SeqCst) != before {
        if let Some(reason) = *failure {
            return Err(reason);
        }
    }
    let opened = open().await;
    *failure = opened.err();
    tries.fetch_add(1, Ordering::SeqCst);
    opened
}

/// Answers requests. A test has one that does not ask Maple.
trait Upstream: Send + Sync + 'static {
    fn answer<W: AsyncWrite + Unpin + Send>(
        &self,
        request: Zeroizing<Vec<u8>>,
        to: &mut Answer<W>,
    ) -> impl Future<Output = Result<()>> + Send;
}

impl Upstream for Maple {
    async fn answer<W: AsyncWrite + Unpin + Send>(
        &self,
        request: Zeroizing<Vec<u8>>,
        to: &mut Answer<W>,
    ) -> Result<()> {
        let input = decode(&request)?;
        drop(request);
        timeout(Duration::from_secs(600), self.relay(input, to))
            .await
            .map_err(|_| "request_timeout")
            .and_then(|result| result)
    }
}

/// Serves the connections of the user GATEWAY, each on a task of its own.
async fn serve(listener: UnixListener, gateway: u32, upstream: Arc<impl Upstream>) {
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            // Out of descriptors: some come free as requests end.
            tokio::time::sleep(Duration::from_millis(50)).await;
            continue;
        };
        if stream.peer_cred().is_ok_and(|peer| peer.uid() == gateway) {
            let upstream = Arc::clone(&upstream);
            tokio::spawn(async move { serve_one(stream, &*upstream).await });
        }
    }
}

async fn serve_one(stream: UnixStream, upstream: &impl Upstream) {
    let (mut from, to) = stream.into_split();
    let mut to: Answer<OwnedWriteHalf> = Answer::new(to);
    let answered = async {
        let result = match timeout(Duration::from_secs(30), read_request(&mut from)).await {
            Ok(Ok(request)) => tokio::select! {
                result = upstream.answer(request, &mut to) => result,
                // Nothing follows a request. The gateway closed the connection,
                // and dropping the answer ends the request at Maple.
                _ = from.read_u8() => return,
            },
            Ok(Err(reason)) => Err(reason),
            Err(_) => Err("request_read_failed"),
        };
        let _ = match result {
            Ok(()) => to.send(&[END]).await,
            Err(reason) => to.failure(reason).await,
        };
    };
    answered.await;
}

async fn read_request(from: &mut (impl AsyncRead + Unpin)) -> Result<Zeroizing<Vec<u8>>> {
    let length = from.read_u32().await.map_err(|_| "request_read_failed")? as usize;
    if length > REQUEST_LIMIT {
        return Err("request_too_large");
    }
    let mut request = Zeroizing::new(vec![0; length]);
    from.read_exact(&mut request)
        .await
        .map_err(|_| "request_read_failed")?;
    Ok(request)
}

/// The socket that this process was given as its stdin, and the user that may
/// connect to it.
fn listening() -> Option<(std::os::unix::net::UnixListener, u32)> {
    let gateway = std::env::var("MAPLE_GATEWAY_UID").ok()?.parse().ok()?;
    let socket = std::io::stdin().as_fd().try_clone_to_owned().ok()?;
    let listener = std::os::unix::net::UnixListener::from(socket);
    listener.set_nonblocking(true).ok()?;
    Some((listener, gateway))
}

/// Tells the gateway about each new session, for its log.
async fn report_sessions(maple: Arc<Maple>) {
    let mut last = None;
    loop {
        if let Ok(Some(id)) = maple.client.get_session_id() {
            if last.replace(id) != Some(id) {
                let mut out = std::io::stdout().lock();
                let _ = out.write_all(b"session\n").and_then(|_| out.flush());
            }
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

fn serve_until_stopped() -> ExitCode {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build();
    let (Ok(runtime), Some((listener, gateway)), Ok(maple)) = (runtime, listening(), Maple::new(2))
    else {
        return ExitCode::FAILURE;
    };
    let maple = Arc::new(maple);
    runtime.block_on(async {
        let Ok(listener) = UnixListener::from_std(listener) else {
            return ExitCode::FAILURE;
        };
        tokio::spawn(report_sessions(Arc::clone(&maple)));
        serve(listener, gateway, maple).await;
        ExitCode::SUCCESS
    })
}

fn serve_stdin() -> ExitCode {
    let mut request = Zeroizing::new(Vec::new());
    let read = std::io::stdin()
        .take((REQUEST_LIMIT + 1) as u64)
        .read_to_end(&mut request)
        .map_err(|_| "request_read_failed")
        .and_then(|length| {
            if length > REQUEST_LIMIT {
                Err("request_too_large")
            } else {
                Ok(())
            }
        });
    let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        return ExitCode::FAILURE;
    };
    let code = runtime.block_on(async {
        let mut to = Answer::new(tokio::io::stdout());
        let result = match read.and_then(|_| Maple::new(1)) {
            Ok(maple) => maple.answer(request, &mut to).await,
            Err(reason) => Err(reason),
        };
        match result {
            Ok(()) => ExitCode::SUCCESS,
            Err(reason) => {
                eprintln!("maple.{reason}");
                let _ = to.failure(reason).await;
                ExitCode::FAILURE
            }
        }
    });
    // Do not wait for a write to a pipe that nobody reads.
    runtime.shutdown_background();
    code
}

fn main() -> ExitCode {
    // No tracing subscriber: SDK/provider diagnostics must not log plaintext.
    std::panic::set_hook(Box::new(|_| eprintln!("maple.adapter_failed")));
    let mut arguments = std::env::args().skip(1);
    match (arguments.next().as_deref(), arguments.next()) {
        (None, _) => serve_stdin(),
        (Some("--serve"), None) => serve_until_stopped(),
        _ => ExitCode::FAILURE,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn request() -> Value {
        json!({"api_key":"test", "cache_root":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "body":{"model":MODEL,"stream":true,"messages":[{"role":"user","content":"PONG"}]}})
    }

    #[test]
    fn restricts_model_and_transport() {
        for (key, value) in [
            ("model", json!("deepseek-v4-1-flash")),
            ("stream", json!(false)),
            ("n", json!(2)),
        ] {
            let mut request = request();
            request["body"][key] = value;
            assert!(decode(&serde_json::to_vec(&request).unwrap()).is_err());
        }
        let mut request = request();
        request["backend"] = json!("https://attacker.example");
        assert!(decode(&serde_json::to_vec(&request).unwrap()).is_err());
    }

    #[test]
    fn binds_the_wire_model_to_the_selected_policy() {
        assert!(ManagedModel::parse("inkling-2-small").is_none());
        for model in [
            ManagedModel::DeepSeek,
            ManagedModel::Flash1214,
            ManagedModel::Flash1214Uncensored,
            ManagedModel::Ergo,
            ManagedModel::InklingUncensored,
        ] {
            let mut value = request();
            value["body"]["model"] = json!(model.id());
            let input = decode(&serde_json::to_vec(&value).unwrap()).unwrap();
            assert_eq!(input.model, model);
            let wire: Value = serde_json::from_slice(&input.body).unwrap();
            assert_eq!(wire["model"], model.id());
        }
    }

    #[test]
    fn strips_caller_cache_fields_and_requires_usage() {
        let mut request = request();
        for field in [
            "cache_salt",
            "cache_namespace_root",
            "prompt_cache_key",
            "prompt_cache_options",
            "prompt_cache_retention",
            "user",
        ] {
            request["body"][field] = json!("caller-controlled");
        }
        request["body"]["stream_options"] = json!({"include_usage":false});
        let input = decode(&serde_json::to_vec(&request).unwrap()).unwrap();
        let body: Value = serde_json::from_slice(&input.body).unwrap();
        assert_eq!(body["stream_options"]["include_usage"], true);
        assert!(!input.body.windows(17).any(|w| w == b"caller-controlled"));
    }

    #[test]
    fn invalid_roots_cannot_silently_share_cache() {
        for root in [Value::Null, json!(""), json!("abc")] {
            let mut request = request();
            request["cache_root"] = root;
            assert!(decode(&serde_json::to_vec(&request).unwrap()).is_err());
        }
    }

    /// Every reason the helper can fail with before a status line, except
    /// consumer_closed: the parent has gone and reads nothing. The parent's
    /// adapterFailures (internal/maple/client.go) must have exactly these keys;
    /// a Go test reads this list from this file.
    const PRE_STATUS_REASONS: &[&str] = &[
        "attestation_rejected",
        "encrypted_request_failed",
        "response_start_timeout",
        "request_timeout",
        "client_initialization_failed",
        "invalid_policy",
        "request_construction_failed",
        "invalid_send_budget",
        "request_read_failed",
        "request_too_large",
        "invalid_request",
        "invalid_request_fields",
        "invalid_credential",
        "invalid_cache_root",
        "missing_body",
        "invalid_body",
        "unsupported_request",
        "encode_failed",
        "error_body_timeout",
        "encrypted_body_failed",
        "error_body_too_large",
    ];

    #[test]
    fn attestation_rejection_is_told_apart_from_other_send_failures() {
        assert_eq!(
            send_failure(&maple_sdk::Error::AttestationVerificationFailed(
                "PCR0 is not approved by the configured trust policy".into()
            )),
            "attestation_rejected"
        );
        for other in [
            maple_sdk::Error::Session("x".into()),
            maple_sdk::Error::InvalidResponse("x".into()),
            maple_sdk::Error::KeyExchange("x".into()),
            maple_sdk::Error::Configuration("x".into()),
        ] {
            assert_eq!(send_failure(&other), "encrypted_request_failed");
        }
    }

    #[test]
    fn failure_line_is_one_short_fixed_json_object() {
        for reason in PRE_STATUS_REASONS {
            let line = failure_line(reason);
            // The parent reads at most 64 bytes, newline included.
            assert!(line.len() <= 64 && line.ends_with('\n'), "{reason}");
            let parsed: Value = serde_json::from_str(&line).unwrap();
            assert_eq!(parsed, json!({ "error": reason }));
        }
    }

    #[test]
    fn error_status_relays_only_allowlisted_codes() {
        assert_eq!(
            error_code(br#"{"status":403,"message":"Usage limit reached","error":{"message":"Usage limit reached","code":"usage_limit_reached"}}"#),
            Some("usage_limit_reached")
        );
        assert_eq!(
            error_code(br#"{"code":"model_not_available_on_plan"}"#),
            Some("model_not_available_on_plan")
        );
        for body in [
            &br#"{"error":{"code":"prompt says secret"}}"#[..],
            br#"{"error":{"code":7}}"#,
            br#"{"error":"usage_limit_reached"}"#,
            b"not json usage_limit_reached",
            b"",
        ] {
            assert_eq!(error_code(body), None);
        }
        for code in ERROR_CODES {
            let line = status_line(403, Some(code));
            // The parent reads at most 64 bytes, newline included.
            assert!(line.len() <= 64 && line.ends_with('\n'), "{code}");
            let parsed: Value = serde_json::from_str(&line).unwrap();
            assert_eq!(parsed, json!({"status": 403, "code": code}));
        }
        assert_eq!(status_line(403, None), "{\"status\":403}\n");
    }

    #[tokio::test]
    async fn a_written_status_suppresses_the_failure_line() {
        let mut early = Answer::new(Vec::new());
        early.failure("attestation_rejected").await.unwrap();
        assert_eq!(early.out, b"{\"error\":\"attestation_rejected\"}\n");
        let mut late = Answer::new(Vec::new());
        late.status(401, None).await.unwrap();
        late.failure("encrypted_body_failed").await.unwrap();
        assert_eq!(late.out, b"{\"status\":401}\n");
    }

    #[tokio::test]
    async fn a_failed_status_write_still_suppresses_the_failure_line() {
        let (gone, other) = tokio::io::duplex(1);
        drop(other);
        let mut answer = Answer::new(gone);
        assert_eq!(answer.status(200, None).await, Err("consumer_closed"));
        assert_eq!(
            answer.failure("request_timeout").await,
            Ok(()),
            "wrote a reason"
        );
    }

    #[tokio::test]
    async fn requests_that_wait_for_a_session_share_one_try() {
        use std::sync::atomic::{AtomicBool, AtomicUsize};
        for succeeds in [true, false] {
            let (opening, tries) = (Mutex::new(None), AtomicU64::new(0));
            let (ready, opened) = (AtomicBool::new(false), AtomicUsize::new(0));
            let open = || async {
                opened.fetch_add(1, Ordering::SeqCst);
                tokio::task::yield_now().await;
                ready.store(succeeds, Ordering::SeqCst);
                succeeds.then_some(()).ok_or("encrypted_request_failed")
            };
            let ask = || once_for_all(&opening, &tries, || ready.load(Ordering::SeqCst), open);
            let all = futures::future::join_all((0..40).map(|_| ask())).await;
            assert_eq!(opened.load(Ordering::SeqCst), 1);
            assert!(all.iter().all(|one| one.is_ok() == succeeds));
            // One that comes after a failure tries again.
            assert_eq!(ask().await.is_ok(), succeeds);
            assert_eq!(opened.load(Ordering::SeqCst), if succeeds { 1 } else { 2 });
        }
    }

    /// Answers with what the request says, and notes those that are cut off.
    struct Echo {
        cut_off: tokio::sync::mpsc::UnboundedSender<()>,
    }

    impl Upstream for Echo {
        async fn answer<W: AsyncWrite + Unpin + Send>(
            &self,
            request: Zeroizing<Vec<u8>>,
            to: &mut Answer<W>,
        ) -> Result<()> {
            if *request == b"refuse" {
                return Err("invalid_request");
            }
            to.status(200, None).await?;
            to.send(&request).await?;
            match &request[..] {
                b"break" => Err("encrypted_body_failed"),
                b"panic" => panic!("synthetic"),
                b"hang" => {
                    struct Noted(tokio::sync::mpsc::UnboundedSender<()>);
                    impl Drop for Noted {
                        fn drop(&mut self) {
                            let _ = self.0.send(());
                        }
                    }
                    let _noted = Noted(self.cut_off.clone());
                    std::future::pending().await
                }
                _ => Ok(()),
            }
        }
    }

    struct Served {
        path: std::path::PathBuf,
        cut_off: tokio::sync::mpsc::UnboundedReceiver<()>,
    }

    impl Drop for Served {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.path);
        }
    }

    /// Serves on a socket for the user of this process, or for another one.
    fn served(name: &str, same_user: bool) -> Served {
        let path = std::env::temp_dir().join(format!("maple-{name}-{}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).unwrap();
        let user = std::os::unix::fs::MetadataExt::uid(&std::fs::metadata(&path).unwrap());
        let (sender, cut_off) = tokio::sync::mpsc::unbounded_channel();
        let echo = Arc::new(Echo { cut_off: sender });
        tokio::spawn(serve(
            listener,
            if same_user { user } else { user + 1 },
            echo,
        ));
        Served { path, cut_off }
    }

    async fn ask(at: &Served, request: &[u8]) -> UnixStream {
        let mut stream = UnixStream::connect(&at.path).await.unwrap();
        let _ = stream.write_u32(request.len() as u32).await;
        let _ = stream.write_all(request).await;
        stream
    }

    async fn reply(at: &Served, request: &[u8]) -> Vec<u8> {
        let mut all = Vec::new();
        let _ = ask(at, request).await.read_to_end(&mut all).await;
        all
    }

    #[tokio::test]
    async fn only_a_complete_answer_ends_with_the_mark() {
        let at = served("mark", true);
        assert_eq!(reply(&at, b"hello").await, b"{\"status\":200}\nhello\x04");
        assert_eq!(
            reply(&at, b"refuse").await,
            b"{\"error\":\"invalid_request\"}\n"
        );
        assert_eq!(reply(&at, b"break").await, b"{\"status\":200}\nbreak");
        // A panic ends its own request and no other.
        let mut other = ask(&at, b"hang").await;
        other.read_exact(&mut [0; 19]).await.unwrap();
        assert_eq!(reply(&at, b"panic").await, b"{\"status\":200}\npanic");
        assert_eq!(
            reply(&at, b"still here").await,
            b"{\"status\":200}\nstill here\x04"
        );
    }

    #[tokio::test]
    async fn a_closed_connection_ends_its_request() {
        let mut at = served("closed", true);
        let mut stream = ask(&at, b"hang").await;
        stream.read_exact(&mut [0; 19]).await.unwrap();
        drop(stream);
        at.cut_off.recv().await.unwrap();
    }

    #[tokio::test]
    async fn no_other_user_is_answered() {
        let at = served("user", false);
        assert_eq!(reply(&at, b"hello").await, b"");
    }

    #[tokio::test]
    async fn requests_are_bounded_and_whole() {
        let at = served("bounds", true);
        let mut stream = UnixStream::connect(&at.path).await.unwrap();
        stream.write_u32(REQUEST_LIMIT as u32 + 1).await.unwrap();
        let mut all = Vec::new();
        stream.read_to_end(&mut all).await.unwrap();
        assert_eq!(all, b"{\"error\":\"request_too_large\"}\n");
        let mut stream = UnixStream::connect(&at.path).await.unwrap();
        stream.write_u32(10).await.unwrap();
        stream.write_all(b"short").await.unwrap();
        stream.shutdown().await.unwrap();
        let mut all = Vec::new();
        stream.read_to_end(&mut all).await.unwrap();
        assert_eq!(all, b"{\"error\":\"request_read_failed\"}\n");
    }
}
