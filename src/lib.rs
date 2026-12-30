//! One broker-authorized bodyless GET. HTTP and stdio are SDK-owned imports.
//! Credentials are named only in the proposal; the broker resolves and injects them.
mod command;
mod uri;

use dekopon_provider_sdk::provider::{
    self, Capability, Code, Failure, Http, Proposal, Provider, Stdout, Usage,
};
use dekopon_provider_sdk::provider::{Header, HttpError, HttpErrorCode, Request, method};
use dekopon_provider_sdk::{EffectKind, RiskLevel};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::{
    borrow::Cow,
    fmt,
    io::{Read, Write},
};

const USER_AGENT: &str = concat!(
    "dekopon-provider-curl/",
    env!("CARGO_PKG_VERSION"),
    " (+https://github.com/dekopon-agents/dekopon-provider-curl)"
);
// The README's broker block grants the same. The broker's own ceiling is far higher.
const MAX_RESPONSE_BYTES: usize = 262_144;
const MAX_REQUEST_HEADERS: usize = 32;
const MAX_HEADER_NAME_BYTES: usize = 64;
const MAX_HEADER_VALUE_BYTES: usize = 4_096;
const MAX_REQUEST_HEADER_BYTES: usize = 16_384;
const INVALID_HEADER_NAME: &str = "curl: a header name isn't valid";
const ALLOWED_HEADERS: [&str; 6] = [
    "accept",
    "accept-language",
    "cache-control",
    "if-modified-since",
    "if-none-match",
    "range",
];

/// The curl command provider.
pub struct Curl;
/// A single read-only GET capability.
pub struct Get;

impl Provider for Curl {
    const ID: &'static str = "curl";
    const COMMAND_WORDS: &'static [&'static str] = &["curl"];
    const DESCRIPTION: &'static str = "Performs one bounded broker-authorized bodyless HTTP GET.";
    type Args = command::CurlArgs;
    type Capabilities = (Get,);

    fn propose(args: Self::Args, stdin_piped: bool) -> Result<Proposal<Self>, Usage> {
        command::propose(args, stdin_piped)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
/// Closed input for one authorized bodyless GET.
pub struct GetInput {
    #[schemars(length(min = 1, max = 4096))]
    uri: String,
    #[serde(default)]
    method: GetMethod,
    #[serde(default)]
    #[schemars(length(max = 32))]
    headers: Vec<InputHeader>,
    /// Set by -H @-; stdin is read at invocation, never during argv parsing.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    stdin_headers: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    stdin_header_index: Option<usize>,
    /// Original argv byte count, set by run-command when -H @- is proposed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    argv_bytes: Option<usize>,
}
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
enum GetMethod {
    #[default]
    #[serde(rename = "GET")]
    Get,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct InputHeader {
    #[schemars(length(min = 1, max = 64))]
    name: String,
    #[schemars(length(max = 4096))]
    value: String,
}

#[derive(Debug)]
/// An invocation failure that omits request URLs, request header values and response bodies.
pub struct CurlError {
    code: Code,
    message: Cow<'static, str>,
}
impl CurlError {
    fn new(code: &'static str, message: impl Into<Cow<'static, str>>) -> Self {
        Self {
            code: Code::new(code),
            message: message.into(),
        }
    }
    fn usage(message: &'static str) -> Self {
        Self {
            code: Code::USAGE,
            message: message.into(),
        }
    }
    fn header_build(error: provider::HttpBuildError) -> Self {
        // Only allowlisted or fixed names reach the SDK. It never includes the value.
        Self {
            code: Code::new("invalid-header"),
            message: error.to_string().into(),
        }
    }
    /// No answer came: `exit` is upstream curl's own exit code for the cause.
    fn no_answer(exit: u8, message: &'static str) -> Self {
        Self {
            code: Code::new("http-failed").exiting(exit),
            message: message.into(),
        }
    }
    fn http_status(status: u16, headers: &[Header]) -> Self {
        let mut message = format!("curl: HTTP status {status}");
        if matches!(status, 429 | 503) {
            if let Some(wait) = response_header(headers, "retry-after", 64) {
                message.push_str(". Try again after ");
                message.push_str(&wait);
                if wait.bytes().all(|b| b.is_ascii_digit()) {
                    message.push_str(" seconds");
                }
            } else if status == 429 {
                message.push_str(". Try again later");
            }
        }
        Self {
            code: Code::new("http-status").exiting(22),
            message: message.into(),
        }
    }
}
impl fmt::Display for CurlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}
impl Failure for CurlError {
    fn code(&self) -> Code {
        self.code
    }
}

impl Capability for Get {
    type Provider = Curl;
    const NAME: &'static str = "get";
    const DESCRIPTION: &'static str =
        "Fetch one HTTPS URL, or explicit loopback HTTP test URL, using one bodyless GET.";
    const EFFECT: EffectKind = EffectKind::ReadOnly;
    const RISK: RiskLevel = RiskLevel::Medium;
    type Input = GetInput;
    type Needs = Http;
    type Error = CurlError;

    fn run(input: Self::Input, http: Http, out: &mut Stdout) -> Result<(), Self::Error> {
        let request = build_request(input, USER_AGENT)?;
        let response = http.send(request).map_err(map_http_error)?;
        // Never emit an untrusted body for a failing status or an oversized response.
        if response.status >= 400 {
            return Err(CurlError::http_status(response.status, &response.headers));
        }
        if response.body.len() > MAX_RESPONSE_BYTES {
            return Err(CurlError::new(
                "response-too-large",
                "broker HTTP response exceeded its limit",
            ));
        }
        out.write_all(&response.body)
            .map_err(|_| CurlError::new("output-closed", "stdout's reader has gone"))?;
        #[cfg(target_arch = "wasm32")]
        if (300..400).contains(&response.status) {
            use dekopon_provider_sdk::export_bindings::dekopon::stdio::streams::write_stderr;
            let status = response.status;
            if status == 304 {
                write_stderr("curl: HTTP 304, not modified, so there is no body\n");
            } else if let Some(location) = response_header(&response.headers, "location", 4096) {
                write_stderr(&format!(
                    "curl: HTTP {status}, not followed. Location: {location}\n"
                ));
            } else {
                write_stderr(&format!("curl: HTTP {status}, not followed\n"));
            }
        }
        Ok(())
    }
}

fn location_login(location: &str) -> Option<std::ops::Range<usize>> {
    let url = location.trim_start_matches(|c| c <= ' ');
    let (scheme, rest) = url
        .split_once(':')
        .filter(|(prefix, _)| !prefix.contains(['/', '\\', '?', '#']))
        .unwrap_or(("", url));

    let normalized = scheme
        .bytes()
        .filter(|b| !matches!(b, b'\t' | b'\r' | b'\n'))
        .map(|b| b.to_ascii_lowercase());
    let special_scheme = ["http", "https", "ftp", "ws", "wss"]
        .iter()
        .any(|name| normalized.clone().eq(name.bytes()));
    // Scheme-relative redirects inherit HTTP(S). Other explicit schemes
    // introduce an authority with exactly // and can have a \ in the login.
    let flexible_slashes = special_scheme || scheme.is_empty();

    // Count separators in the original spelling so ignored controls stay visible.
    let mut start = location.len() - rest.len();
    let mut slashes = 0;
    for byte in rest.bytes() {
        match byte {
            b'/' if flexible_slashes || slashes < 2 => slashes += 1,
            b'\\' if flexible_slashes => slashes += 1,
            b'\t' | b'\r' | b'\n' => {}
            _ => break,
        }
        start += 1;
    }
    if slashes < 2 && !special_scheme {
        return None;
    }
    let authority = location[start..]
        .split(|c| matches!(c, '/' | '?' | '#') || (flexible_slashes && c == '\\'))
        .next()?;
    Some(start..start + authority.rfind('@')?)
}

fn response_header(headers: &[Header], name: &str, limit: usize) -> Option<String> {
    let header = headers.iter().find(|h| h.name.eq_ignore_ascii_case(name))?;
    let mut value = String::from_utf8_lossy(&header.value);
    // The @ can be beyond the display limit.
    if name == "location"
        && let Some(login) = location_login(&value)
    {
        value.to_mut().replace_range(login, "[redacted]");
    }
    // Deletion could join fragments the broker scanned separately.
    let mut chars = value.chars().map(|c| {
        if c.is_control() || matches!(c, '\u{2028}' | '\u{2029}') {
            char::REPLACEMENT_CHARACTER
        } else {
            c
        }
    });
    let mut text: String = chars.by_ref().take(limit).collect();
    if chars.next().is_some() {
        text.push('…');
    }
    (!text.is_empty()).then_some(text)
}

fn header_limit() -> String {
    format!("curl: at most {MAX_REQUEST_HEADERS} headers")
}

fn build_request(input: GetInput, user_agent: &'static str) -> Result<Request, CurlError> {
    uri::validate(&input.uri).map_err(|rule| CurlError::new("invalid-uri", rule.message()))?;
    if input.method != GetMethod::Get {
        return Err(CurlError::usage(
            "input does not match the curl.get contract",
        ));
    }
    let mut headers = input.headers;
    if input.stdin_headers {
        let stdin = provider::stdin()
            .ok_or_else(|| CurlError::usage("curl: -H @-: nothing was piped in"))?;
        let remaining = command::MAX_INPUT_BYTES
            .checked_sub(input.argv_bytes.unwrap_or(0))
            .ok_or_else(|| CurlError::usage("curl: -H @-: piped headers exceed input limit"))?;
        // Read at most budget + 1 bytes, before any UTF-8 conversion or line allocation.
        // The extra byte distinguishes an exact-boundary EOF from an overflow.
        let mut raw = Vec::new();
        stdin
            .take((remaining + 1) as u64)
            .read_to_end(&mut raw)
            .map_err(|_| CurlError::usage("curl: -H @-: invalid piped headers"))?;
        if raw.len() > remaining {
            return Err(CurlError::usage(
                "curl: -H @-: piped headers exceed input limit",
            ));
        }
        if raw.is_empty() {
            return Err(CurlError::usage("curl: -H @-: nothing was piped in"));
        }
        let text = std::str::from_utf8(&raw)
            .map_err(|_| CurlError::usage("curl: -H @-: invalid piped headers"))?;
        let mut piped_headers = Vec::new();
        for line in text.split_terminator('\n') {
            let line = line.strip_suffix('\r').unwrap_or(line);
            if !line.trim().is_empty() {
                piped_headers.push(command::parse_header(line).map_err(|e| {
                    CurlError::usage(e.message("curl: -H @-: invalid piped headers"))
                })?);
            }
        }
        let index = input.stdin_header_index.unwrap_or(headers.len());
        if index > headers.len() {
            return Err(CurlError::usage(
                "input does not match the curl.get contract",
            ));
        }
        headers.splice(index..index, piped_headers);
    } else if input.stdin_header_index.is_some() || input.argv_bytes.is_some() {
        return Err(CurlError::usage(
            "input does not match the curl.get contract",
        ));
    }
    if headers.len() > MAX_REQUEST_HEADERS {
        return Err(CurlError::new("invalid-header", header_limit()));
    }
    let mut total = 0_usize;
    let mut request = Request::new(method::GET, input.uri)
        .map_err(|error| CurlError::new("invalid-uri", error.to_string()))?;
    for header in headers {
        let invalid_name = || CurlError::new("invalid-header", INVALID_HEADER_NAME);
        if header.name.len() > MAX_HEADER_NAME_BYTES {
            return Err(invalid_name());
        }
        let name = header.name.to_ascii_lowercase();
        if !ALLOWED_HEADERS.contains(&name.as_str()) {
            // Use the SDK's HTTP token check before quoting a caller-supplied name.
            let checked = Header::text(name, "").map_err(|_| invalid_name())?;
            return Err(CurlError::new(
                "invalid-header",
                format!(
                    "curl: header {} can't be sent. Allowed: {}",
                    checked.name,
                    ALLOWED_HEADERS.join(", ")
                ),
            ));
        }
        if header.value.len() > MAX_HEADER_VALUE_BYTES {
            return Err(CurlError::new(
                "invalid-header",
                format!("curl: header {name} has a value over {MAX_HEADER_VALUE_BYTES} bytes"),
            ));
        }
        if header.value.bytes().any(|b| b.is_ascii_control()) {
            return Err(CurlError::new(
                "invalid-header",
                format!("curl: header {name} has a control character in its value"),
            ));
        }
        total = total
            .checked_add(name.len() + header.value.len() + 4)
            .filter(|n| *n <= MAX_REQUEST_HEADER_BYTES)
            .ok_or_else(|| {
                CurlError::new(
                    "invalid-header",
                    format!("curl: at most {MAX_REQUEST_HEADER_BYTES} bytes of headers"),
                )
            })?;
        request
            .headers
            .push(Header::text(name, header.value).map_err(CurlError::header_build)?);
    }
    request
        .headers
        .push(Header::text("user-agent", user_agent).map_err(CurlError::header_build)?);
    debug_assert!(request.body.is_empty());
    Ok(request)
}

fn map_http_error(error: HttpError) -> CurlError {
    match error.code {
        HttpErrorCode::Denied | HttpErrorCode::HostCallLimit => {
            CurlError::new("http-denied", "broker HTTP request was denied")
        }
        HttpErrorCode::RequestTooLarge => CurlError::new(
            "request-too-large",
            "broker HTTP request exceeded its limit",
        ),
        HttpErrorCode::ResponseTooLarge => CurlError::new(
            "response-too-large",
            "broker HTTP response exceeded its limit",
        ),
        HttpErrorCode::Timeout => CurlError {
            code: Code::new("http-timeout").exiting(28),
            message: "broker HTTP request timed out".into(),
        },
        HttpErrorCode::InvalidUri => {
            CurlError::new("invalid-uri", "URI does not match the curl.get policy")
        }
        HttpErrorCode::InvalidHeader => CurlError::new(
            "invalid-header",
            "request headers do not match the curl.get policy",
        ),
        HttpErrorCode::Dns => CurlError::no_answer(6, "curl: (6) Could not resolve host"),
        HttpErrorCode::Connect => CurlError::no_answer(7, "curl: (7) Failed to connect"),
        HttpErrorCode::Tls => CurlError::no_answer(35, "curl: (35) TLS connect error"),
        // Name the code, never `error.message`: that text can carry an address or a body.
        code => CurlError {
            code: Code::new("http-failed"),
            message: format!("broker HTTP request failed ({code})").into(),
        },
    }
}

#[allow(unsafe_code)]
mod export {
    dekopon_provider_sdk::export!(super::Curl);
}

#[test]
fn invalid_user_agent_stops_request_construction_without_echoing_the_value() {
    let input = serde_json::from_str(r#"{"uri":"https://example.com/"}"#).unwrap();
    let error = build_request(input, "bad\nsecret-sentinel").unwrap_err();
    assert_eq!(error.code(), Code::new("invalid-header"));
    assert_eq!(
        error.to_string(),
        r#"HTTP header "user-agent" contains a prohibited byte"#
    );
}
