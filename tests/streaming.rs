//! Buffered HTTP contract: no JSON, status-before-body, and guest pipe semantics.
mod support;
use dekopon_curl_provider::Curl;
use dekopon_provider_sdk::CommandRunOutcome;
use dekopon_provider_sdk::provider::{
    self, Header, HttpError, HttpErrorCode, NativeStdio, Port, Request, Response, StreamedRequest,
    StreamedResponse,
};
use dekopon_provider_sdk_testkit::{Harness, HttpScript, Native, conformance};
use serde_json::json;
use std::{
    io::{self, Read, Write},
    process::{Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};
use support::component;

fn script(status: u16, body: Vec<u8>) -> HttpScript {
    HttpScript::new(
        "example.com",
        "GET",
        Response {
            status,
            headers: vec![],
            body,
        },
    )
}
fn proposal_with_budget(stdin_len: usize) -> Result<serde_json::Value, String> {
    let url = "https://example.com/path";
    let flag_len = 24_576 - stdin_len - url.len() - 2 - 2;
    let flag = format!("-s{}", "S".repeat(flag_len - 2));
    let words = vec![flag, "-H".into(), "@-".into(), url.into()];
    let CommandRunOutcome::Proposed { input, .. } = provider::command::<Curl>(&words, true) else {
        return Err(format!(
            "budgeted proposal refused for {stdin_len} stdin bytes"
        ));
    };
    Ok(input)
}
#[test]
fn combined_argv_and_raw_pipe_byte_limit_is_exact() -> Result<(), String> {
    for bytes in [
        b"Accept: x".as_slice(), // no final terminator
        b"Accept: x\n".as_slice(),
        b"Accept: x\r\n".as_slice(),
    ] {
        let input = proposal_with_budget(bytes.len())?;
        assert_eq!(input["argv_bytes"], 24_576 - bytes.len());
        let native = Native::<Curl>::new()
            .stdin(bytes.to_vec())
            .http(script(200, vec![]));
        let result = native.call("curl.get", &input.to_string());
        assert_eq!(result.status, 0, "{}", result.stderr);
        assert_eq!(native.requests().len(), 1);
        let over = Native::<Curl>::new()
            .stdin([bytes, b"\n"].concat())
            .http(script(200, vec![]));
        let result = over.call("curl.get", &input.to_string());
        assert_eq!(
            result.status, 2,
            "CRLF and final terminators count as raw bytes"
        );
        assert!(over.requests().is_empty());
    }
    Ok(())
}
struct Measured {
    source: io::Cursor<Vec<u8>>,
    count: Arc<AtomicUsize>,
}
impl Read for Measured {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.source.read(buf)?;
        self.count.fetch_add(n, Ordering::SeqCst);
        Ok(n)
    }
}
#[test]
fn oversized_unterminated_line_never_reads_unbounded_input_or_calls_http() {
    let read = Arc::new(AtomicUsize::new(0));
    let opened = Arc::new(AtomicUsize::new(0));
    let exit = provider::with_port(
        OpenOnly {
            opened: opened.clone(),
        },
        || {
            provider::invoke_native::<Curl>("curl.get",
            &json!({"uri":"https://example.com/path", "stdin_headers":true, "stdin_header_index":0}).to_string(),
            NativeStdio { stdin: Some(Box::new(Measured { source: io::Cursor::new(vec![b'x'; 1_048_576]), count: read.clone() })), stdout: Box::new(io::sink()) })
        },
    );
    assert_eq!(exit.status, 2);
    assert_eq!(opened.load(Ordering::SeqCst), 0);
    assert!(
        read.load(Ordering::SeqCst) <= 24_577,
        "read {} bytes before refusing",
        read.load(Ordering::SeqCst)
    );
}
#[test]
fn clean_body_is_exact_bytes_not_a_json_envelope() {
    let body = b"first\n\x00\xfflast\n".to_vec();
    let result = Native::<Curl>::new().http(script(200, body.clone())).call(
        "curl.get",
        &json!({"uri":"https://example.com/path"}).to_string(),
    );
    assert_eq!(result.status, 0, "{}", result.stderr);
    assert_eq!(result.stdout, body);
    assert!(result.stderr.is_empty());
}
#[test]
fn buffered_response_boundary_refuses_oversize_without_partial_output() {
    for size in [262_143, 262_144, 262_145] {
        let body = vec![b'x'; size];
        let native = Native::<Curl>::new().http(script(200, body.clone()));
        let result = native.call(
            "curl.get",
            &json!({"uri":"https://example.com/path"}).to_string(),
        );
        assert_eq!(native.requests().len(), 1);
        if size <= 262_144 {
            assert_eq!(result.status, 0, "{}", result.stderr);
            assert_eq!(result.stdout, body);
            assert!(result.stderr.is_empty());
        } else {
            assert_eq!(result.status, 1);
            assert!(result.stdout.is_empty());
            assert_eq!(
                result.stderr.trim(),
                "broker HTTP response exceeded its limit"
            );
        }
    }
}
#[test]
fn failing_http_status_is_exit_22_and_discards_body_before_write() {
    let date = "Wed, 21 Oct 2015 07:28:00 GMT";
    let limit = "é".repeat(64);
    for (status, retry, hint) in [
        (400, None, ""),
        (404, None, ""),
        (429, None, ". Try again later"),
        (429, Some("30"), ". Try again after 30 seconds"),
        (429, Some(date), &format!(". Try again after {date}")),
        (500, Some("30"), ""),
        (503, None, ""),
        (503, Some("30"), ". Try again after 30 seconds"),
        (
            503,
            Some("Wed,\r\n 21 Oct 2015 07:28:00 GMT"),
            ". Try again after Wed,�� 21 Oct 2015 07:28:00 GMT",
        ),
        (
            503,
            Some("left\tright\u{85}a\u{2028}b\u{2029}c"),
            ". Try again after left�right�a�b�c",
        ),
        (
            429,
            Some(limit.as_str()),
            &format!(". Try again after {limit}"),
        ),
        (
            503,
            Some(&format!("{limit}x")),
            &format!(". Try again after {limit}…"),
        ),
        (599, None, ""),
    ] {
        let mut headers = vec![Header::text("location", "/private").unwrap()];
        if let Some(value) = retry {
            headers.push(Header {
                name: "Retry-After".into(),
                value: value.as_bytes().to_vec(),
            });
        }
        let native = Native::<Curl>::new().http(HttpScript::new(
            "example.com",
            "GET",
            Response {
                status,
                headers,
                body: b"secret-body-never-written".to_vec(),
            },
        ));
        let result = native.call(
            "curl.get",
            &json!({"uri":"https://example.com/path"}).to_string(),
        );
        assert_eq!(native.requests().len(), 1);
        assert_eq!(result.status, 22, "{status}: {}", result.stderr);
        assert!(result.stdout.is_empty(), "status {status}");
        assert!(!result.stderr.contains("leftright"));
        assert_eq!(result.stderr, format!("curl: HTTP status {status}{hint}\n"));
    }
    for status in [200, 204, 301, 302, 399] {
        let result = Native::<Curl>::new()
            .http(script(status, b"ok".to_vec()))
            .call(
                "curl.get",
                &json!({"uri":"https://example.com/path"}).to_string(),
            );
        assert_eq!(result.status, 0, "{status}");
        assert_eq!(result.stdout, b"ok", "{status}");
    }
}
#[test]
fn required_headers_are_read_at_invoke_and_empty_stdin_is_usage_two() {
    let input = json!({"uri":"https://example.com/path", "headers":[{"name":"accept","value":"first"},{"name":"range","value":"bytes=0-9"}], "stdin_headers":true, "stdin_header_index":1});
    let native = Native::<Curl>::new()
        .stdin(b"Accept-Language: en\n".to_vec())
        .http(script(200, b"body".to_vec()));
    let result = native.call("curl.get", &input.to_string());
    assert_eq!(result.status, 0, "{}", result.stderr);
    assert_eq!(result.stdout, b"body");
    assert_eq!(
        native.requests()[0]
            .headers
            .iter()
            .map(|h| h.name.as_str())
            .collect::<Vec<_>>(),
        ["accept", "accept-language", "range", "user-agent"]
    );
    for native in [Native::<Curl>::new(), Native::new().stdin(Vec::new())] {
        let result = native.call("curl.get", &input.to_string());
        assert_eq!(result.status, 2);
        assert!(result.stdout.is_empty());
        assert!(native.requests().is_empty());
    }
}
struct Closed;
impl Write for Closed {
    fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
        Err(io::ErrorKind::BrokenPipe.into())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
struct OpenOnly {
    opened: Arc<AtomicUsize>,
}
impl Port for OpenOnly {
    fn now_unix_millis(&mut self) -> u64 {
        0
    }
    fn now_nanos(&mut self) -> u64 {
        0
    }
    fn fill_random(&mut self, bytes: &mut [u8]) {
        bytes.fill(0);
    }
    fn settings(&mut self) -> Option<String> {
        None
    }
    fn send(&mut self, request: Request) -> Result<Response, HttpError> {
        assert_eq!(request.method, "GET");
        assert!(request.body.is_empty());
        self.opened.fetch_add(1, Ordering::SeqCst);
        Ok(Response {
            status: 200,
            headers: vec![],
            body: b"first\nsecond\n".to_vec(),
        })
    }
    fn stream(&mut self, _: StreamedRequest<'_>) -> Result<StreamedResponse, HttpError> {
        Err(HttpError {
            code: HttpErrorCode::Denied,
            message: "no asset".into(),
        })
    }
}
#[test]
fn native_send_to_closed_stdout_exits_141_without_error_text() {
    let opened = Arc::new(AtomicUsize::new(0));
    let exit = provider::with_port(
        OpenOnly {
            opened: opened.clone(),
        },
        || {
            provider::invoke_native::<Curl>(
                "curl.get",
                &json!({"uri":"https://example.com/path"}).to_string(),
                NativeStdio {
                    stdin: None,
                    stdout: Box::new(Closed),
                },
            )
        },
    );
    assert_eq!(opened.load(Ordering::SeqCst), 1);
    assert_eq!(exit.status, 141);
    assert!(exit.stderr.is_empty());
}
// Local smoke only: the testkit does not wire two checked components into a pipe.
// Feed real-component curl bytes to the local rg executable when requested.
#[test]
fn local_curl_component_to_rg_pipe_smoke() -> Result<(), Box<dyn std::error::Error>> {
    if std::env::var_os("DEKOPON_LOCAL_RG_PIPE").is_none() {
        return Ok(());
    }
    let run = Harness::<Curl>::get(component()?).http(HttpScript::new(
        "localhost",
        "GET",
        Response {
            status: 200,
            headers: vec![],
            body: b"needle\nother\n".to_vec(),
        },
    ));
    let origin = run.origin().unwrap().to_owned();
    let curl = run.call("curl.get", json!({"uri":format!("{origin}/pipe")}))?;
    assert_eq!(curl.status, 0, "{}", curl.stderr);
    let mut rg = Command::new("rg")
        .args(["^needle$"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    rg.stdin.take().unwrap().write_all(&curl.stdout)?;
    let match_output = rg.wait_with_output()?;
    assert!(match_output.status.success());
    assert_eq!(match_output.stdout, b"needle\n");
    Ok(())
}
#[test]
fn component_reports_redirects_once_and_preserves_stdout() -> support::TestResult {
    let long = format!("/{}", "é".repeat(4095));
    let long_login = format!("//fake-user:fake-pass{}@example.com/new", "x".repeat(4096));
    let sftp_redirect =
        "curl: HTTP 302, not followed. Location: sftp://[redacted]@example.com/new\n";
    for (status, location, expected) in [
        (200, Some("/ignored"), ""),
        (300, None, "curl: HTTP 300, not followed\n"),
        (
            301,
            Some("https://example.com/new"),
            "curl: HTTP 301, not followed. Location: https://example.com/new\n",
        ),
        (
            302,
            Some("https://fake-user:fake-pass@example.com:8443/new"),
            "curl: HTTP 302, not followed. Location: https://[redacted]@example.com:8443/new\n",
        ),
        (
            302,
            Some("//fake-user:fake-pass@example.com/new"),
            "curl: HTTP 302, not followed. Location: //[redacted]@example.com/new\n",
        ),
        (
            302,
            Some(long_login.as_str()),
            "curl: HTTP 302, not followed. Location: //[redacted]@example.com/new\n",
        ),
        (
            302,
            Some("https:///fake-user:fake-pass@example.com/new"),
            "curl: HTTP 302, not followed. Location: https:///[redacted]@example.com/new\n",
        ),
        (
            302,
            Some("///fake-user:fake-pass@example.com/new"),
            "curl: HTTP 302, not followed. Location: ///[redacted]@example.com/new\n",
        ),
        (
            302,
            Some(r"https:\\fake-user:fake-pass@example.com\@name"),
            "curl: HTTP 302, not followed. Location: https:\\\\[redacted]@example.com\\@name\n",
        ),
        (
            302,
            Some(r"/\fake-user:fake-pass@example.com/new"),
            "curl: HTTP 302, not followed. Location: /\\[redacted]@example.com/new\n",
        ),
        (
            302,
            Some("/\t/fake-user:fake-pass@example.com/new"),
            "curl: HTTP 302, not followed. Location: /�/[redacted]@example.com/new\n",
        ),
        (
            302,
            Some(&format!("/\t{long_login}")),
            "curl: HTTP 302, not followed. Location: /�//[redacted]@example.com/new\n",
        ),
        (
            302,
            Some("https:/fake-user:fake-pass@example.com/new"),
            "curl: HTTP 302, not followed. Location: https:/[redacted]@example.com/new\n",
        ),
        (
            302,
            Some("HT\tTP:fake-user:fake-pass@example.com/new"),
            "curl: HTTP 302, not followed. Location: HT�TP:[redacted]@example.com/new\n",
        ),
        (
            302,
            Some(r"sftp://EXAMPLE\fake-user:fake-pass@example.com/new"),
            sftp_redirect,
        ),
        (
            302,
            Some(r"sftp://fake-user:fake-pass\more@example.com/new"),
            sftp_redirect,
        ),
        (
            302,
            Some(r"sftp://\fake-user:fake-pass@example.com/new"),
            sftp_redirect,
        ),
        (
            302,
            Some(&format!(
                r"sftp://EXAMPLE\fake-user:fake-pass{}@example.com/new",
                "x".repeat(4096)
            )),
            sftp_redirect,
        ),
        (
            302,
            Some("ftp:/fake-user:fake-pass@example.com/new"),
            "curl: HTTP 302, not followed. Location: ftp:/[redacted]@example.com/new\n",
        ),
        (
            302,
            Some("ws:/fake-user:fake-pass@example.com/new"),
            "curl: HTTP 302, not followed. Location: ws:/[redacted]@example.com/new\n",
        ),
        (
            302,
            Some("wss:fake-user:fake-pass@example.com/new"),
            "curl: HTTP 302, not followed. Location: wss:[redacted]@example.com/new\n",
        ),
        (
            302,
            Some("W\tsS:\\fake-user@group:fake-pass@example.com\\@name"),
            "curl: HTTP 302, not followed. Location: W�sS:\\[redacted]@example.com\\@name\n",
        ),
        (
            302,
            Some("sftp://example.com/@name"),
            "curl: HTTP 302, not followed. Location: sftp://example.com/@name\n",
        ),
        (
            302,
            Some("sftp:///@name"),
            "curl: HTTP 302, not followed. Location: sftp:///@name\n",
        ),
        (
            302,
            Some(r"https://example.com\@name"),
            "curl: HTTP 302, not followed. Location: https://example.com\\@name\n",
        ),
        (
            302,
            Some("/@name"),
            "curl: HTTP 302, not followed. Location: /@name\n",
        ),
        (
            302,
            Some("../new/@path?key=value"),
            "curl: HTTP 302, not followed. Location: ../new/@path?[redacted]\n",
        ),
        (
            302,
            Some("https://example.com/@name"),
            "curl: HTTP 302, not followed. Location: https://example.com/@name\n",
        ),
        (
            302,
            Some("/left\tright\u{85}a\u{2028}b\u{2029}c"),
            "curl: HTTP 302, not followed. Location: /left�right�a�b�c\n",
        ),
        (
            304,
            Some("/ignored"),
            "curl: HTTP 304, not modified, so there is no body\n",
        ),
        (
            307,
            Some(long.as_str()),
            &format!("curl: HTTP 307, not followed. Location: {long}\n"),
        ),
        (
            308,
            Some(&format!("{long}x")),
            &format!("curl: HTTP 308, not followed. Location: {long}…\n"),
        ),
    ] {
        let mut headers = vec![
            Header::text("x-value", "private")?,
            Header::text("retry-after", "30")?,
        ];
        if let Some(value) = location {
            headers.push(Header::text("Location", value)?);
        }
        let body = if status == 304 {
            vec![]
        } else {
            vec![0, 0xff, 1]
        };
        let run = Harness::<Curl>::get(component()?).http(HttpScript::new(
            "localhost",
            "GET",
            Response {
                status,
                headers,
                body: body.clone(),
            },
        ));
        let origin = run.origin().unwrap().to_owned();
        let result = run.call("curl.get", json!({"uri":format!("{origin}/old")}))?;
        assert_eq!(result.status, 0, "{}", result.stderr);
        assert_eq!(result.http_calls.len(), 1);
        assert_eq!(result.stdout, body);
        assert!(!result.stderr.contains("fake-user"));
        assert!(!result.stderr.contains("fake-pass"));
        assert!(!result.stderr.contains("leftright"));
        assert_eq!(result.stderr, expected, "HTTP {status}");
    }
    Ok(())
}
#[test]
fn checked_component_sends_clean_body_and_refuses_status_before_body()
-> Result<(), Box<dyn std::error::Error>> {
    conformance::<Curl>(component()?)?;
    let run = Harness::<Curl>::get(component()?).http(HttpScript::new(
        "localhost",
        "GET",
        Response {
            status: 200,
            headers: vec![Header::text("x-value", "one")?],
            body: b"needle\nother\n".to_vec(),
        },
    ));
    let origin = run.origin().unwrap().to_owned();
    let ok = run.call("curl.get", json!({"uri":format!("{origin}/one")}))?;
    assert_eq!(ok.status, 0, "{}", ok.stderr);
    assert_eq!(ok.stdout, b"needle\nother\n");
    assert_eq!(ok.http_calls.len(), 1);
    let fail = Harness::<Curl>::get(component()?).http(HttpScript::new(
        "localhost",
        "GET",
        Response {
            status: 404,
            headers: vec![],
            body: b"secret-body-never-written".to_vec(),
        },
    ));
    let origin = fail.origin().unwrap().to_owned();
    let denied = fail.call("curl.get", json!({"uri":format!("{origin}/missing")}))?;
    assert_eq!(denied.status, 22);
    assert!(denied.stdout.is_empty());
    assert!(!denied.stderr.contains("secret-body-never-written"));
    // The real component and broker fixture must also enforce the bounded response grant.
    let oversized = Harness::<Curl>::get(component()?).http(HttpScript::new(
        "localhost",
        "GET",
        Response {
            status: 200,
            headers: vec![],
            body: vec![b'x'; 262_145],
        },
    ));
    let origin = oversized.origin().unwrap().to_owned();
    let refused = oversized.call("curl.get", json!({"uri":format!("{origin}/large")}));
    assert!(
        refused.is_err(),
        "broker must refuse beyond its 256 KiB grant"
    );
    assert!(refused.unwrap_err().to_string().contains("byte-limit"));
    Ok(())
}
