//! A DRN proposes intent; policy AND an exact owner binding authorize injection.
mod authority;
mod loopback;
mod support;
use async_trait::async_trait;
use authority::{capability, context, principal, request};
use dekopon_broker::{
    Broker, BrokerLimits, CapabilityRoute, ConstraintCatalog, ConstraintSet, IdentityDirectory,
    InMemoryAuditLog, PolicyEngine, PolicyWorld, SecretCatalog, SecretMaterial,
    SecretResolutionError, SecretResolver, SecretUseBinding,
};
use dekopon_broker_host::{
    BrokerHostLimits, BrokerProviderRegistry, CommandRunOutcome, asset::AssetInputs,
};
use dekopon_capability::{
    EffectKind, ExecutionConstraints, HttpConstraints, HttpPathRule, InvocationOutcome,
};
use dekopon_core::{SecretDrn, SecretSinkKind, SecretUseProposal};
use loopback::{serve, streams};
use serde_json::Value;
use std::{
    collections::BTreeSet,
    io::{Read, Write},
    net::TcpListener,
    sync::Arc,
    thread,
    time::Duration,
};
use support::{TestResult, component};

const SECRET: &str = "drn:secret:curl/token";
const LEGACY_SECRET: &str = "drn:com.xrl:secret:test:curl/token";
const SECRET_BYTES: &[u8] = b"drn-secret-never-visible";
const PATH: &str = "/api/v1/thing";

fn profile(host: &str) -> ExecutionConstraints {
    ExecutionConstraints {
        timeout_ms: 10_000,
        http: Some(HttpConstraints {
            allowed_hosts: vec![host.to_owned()],
            allowed_methods: vec!["GET".into()],
            max_requests: 1,
            max_request_bytes: loopback::MAX_REQUEST_BYTES,
            max_response_bytes: 262_144,
            allow_plaintext_loopback: true,
            propagate_trace: false,
            request_templates: Vec::new(),
            signed_download: None,
        }),
        storage: None,
        asset: None,
        secret_use: None,
    }
}
fn mock_http() -> std::io::Result<(String, loopback::Server)> {
    serve(|stream| {
        stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
    })
}
fn mock_late_echo() -> std::io::Result<(String, loopback::Server)> {
    serve(|stream| {
        let mut first = vec![b'a'; 64];
        first.extend_from_slice(&SECRET_BYTES[..8]);
        let mut second = SECRET_BYTES[8..].to_vec();
        second.extend_from_slice(b"tail");
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            first.len() + second.len()
        );
        stream.write_all(head.as_bytes())?;
        stream.write_all(&first)?;
        stream.flush()?;
        thread::sleep(Duration::from_millis(75));
        stream.write_all(&second)
    })
}
#[derive(Debug)]
struct StaticSecretResolver;
#[async_trait]
impl SecretResolver for StaticSecretResolver {
    async fn resolve(&self, _secret: &SecretDrn) -> Result<SecretMaterial, SecretResolutionError> {
        Ok(SecretMaterial::new(SECRET_BYTES.to_vec()))
    }
}
async fn broker(
    host: &str,
    binding: Option<(SecretSinkKind, Option<&str>)>,
    audit: Arc<InMemoryAuditLog>,
) -> TestResult<Broker<InMemoryAuditLog>> {
    let registry =
        BrokerProviderRegistry::load([component()?], BrokerHostLimits::default()).await?;
    let world = PolicyWorld::new(
        [principal("allowed-caller")?],
        [(capability()?, "curl".parse()?)],
    )?
    .with_secrets([SECRET.parse()?]);
    let policy = format!(
        r#"
        @id("caller-may-fetch") permit(principal == Dekopon::Principal::"allowed-caller",
            action == Dekopon::Action::"curl.get", resource == Dekopon::Provider::"curl")
            when {{ context.agent == "curl-test" && context.via == "gateway" }};
        @id("caller-may-use-token") permit(principal == Dekopon::Principal::"allowed-caller",
            action == Dekopon::Action::"secret.use", resource == Dekopon::Secret::"{SECRET}")
            when {{ context.capability == "curl.get" && context.provider == "curl" }};
    "#
    );
    let constraints = ConstraintSet {
        route: CapabilityRoute::Generic,
        egress_profile: None,
        provider: "curl".parse()?,
        effect: EffectKind::ReadOnly,
        risk: dekopon_core::RiskLevel::Medium,
        default_secret_use: None,
        constraints: profile(host),
    };
    let broker = Broker::new(
        registry,
        principal("broker-test")?,
        PolicyEngine::new(&policy, &world)?,
        ConstraintCatalog::new([(capability()?, constraints)])?,
        IdentityDirectory::empty(),
        audit,
        BrokerLimits::default(),
    )?;
    let Some((sink, username)) = binding else {
        return Ok(broker);
    };
    let catalog = SecretCatalog::new(
        vec![SecretUseBinding {
            binding_id: "curl-token".to_owned(),
            secret: SECRET.parse()?,
            capabilities: BTreeSet::from([capability()?]),
            sink,
            basic_username: username.map(str::to_owned),
            allowed_hosts: vec![host.to_owned()],
            allowed_methods: vec!["GET".to_owned()],
            allowed_paths: vec![HttpPathRule::Exact {
                path: PATH.to_owned(),
            }],
            allow_query: false,
            max_injections: 1,
        }],
        Arc::new(StaticSecretResolver),
    )?;
    Ok(broker.with_secret_catalog(catalog)?)
}
async fn proposal(
    broker: &Broker<InMemoryAuditLog>,
    args: &[&str],
) -> TestResult<(Value, Option<SecretUseProposal>)> {
    let result = broker
        .run_command(
            &context("allowed-caller")?,
            None,
            None,
            "curl",
            &args.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>(),
            false,
        )
        .await?;
    let CommandRunOutcome::Proposed {
        capability,
        input,
        secret_use,
    } = result
    else {
        return Err(format!("expected proposal, got {result:?}").into());
    };
    assert_eq!(capability.as_str(), "curl.get");
    assert!(!input.to_string().contains(SECRET));
    Ok((input, secret_use))
}
#[tokio::test(flavor = "multi_thread")]
async fn bearer_and_basic_secrets_require_policy_and_binding_and_never_enter_guest_or_audit()
-> TestResult {
    let audit = Arc::new(InMemoryAuditLog::new(32).unwrap());
    for (index, sink, username) in [
        ("bearer", SecretSinkKind::HttpBearer, None),
        ("basic", SecretSinkKind::HttpBasic, Some("user-a")),
    ] {
        let (host, server) = mock_http()?;
        let broker = broker(&host, Some((sink, username)), Arc::clone(&audit)).await?;
        let uri = format!("http://{host}{PATH}");
        let basic = format!("user-a:{SECRET}");
        let words = if username.is_some() {
            vec!["-u", basic.as_str(), uri.as_str()]
        } else {
            vec!["--oauth2-bearer", SECRET, uri.as_str()]
        };
        let (input, secret_use) = proposal(&broker, &words).await?;
        assert!(secret_use.is_some());
        let (assets, mut stdout) = streams()?;
        let result = broker
            .invoke(
                &context("allowed-caller")?,
                None,
                None,
                request(&format!("secret-{index}"), input, secret_use)?,
                assets,
            )
            .await
            .unwrap();
        assert_eq!(
            result.result.outcome,
            InvocationOutcome::Succeeded,
            "{index}: {:?}",
            result.result.error
        );
        let mut text = Vec::new();
        stdout.read_to_end(&mut text).unwrap();
        assert_eq!(text, b"ok");
        let wire = String::from_utf8(server.request(Duration::from_secs(5))?).unwrap();
        assert!(wire.starts_with(&format!("GET {PATH} HTTP/1.1\r\n")));
        assert!(wire.to_ascii_lowercase().contains("authorization: "));
        assert!(
            wire.contains("drn-secret-never-visible")
                || wire.contains("dXNlci1hOmRybi1zZWNyZXQtbmV2ZXItdmlzaWJsZQ==")
        );
    }
    let serialized = serde_json::to_string(&audit.records()).unwrap();
    assert!(
        serialized.contains(SECRET),
        "the public DRN remains attributable"
    );
    assert!(!serialized.contains("drn-secret-never-visible"));
    assert!(!serialized.contains("dXNlci1hOmRybi1zZWNyZXQtbmV2ZXItdmlzaWJsZQ=="));
    Ok(())
}
#[tokio::test(flavor = "multi_thread")]
async fn a_secret_proposal_without_exact_sink_username_or_catalog_is_denied_before_http()
-> TestResult {
    let host = "127.0.0.1:9";
    let uri = format!("http://{host}{PATH}");
    let audit = Arc::new(InMemoryAuditLog::new(24).unwrap());
    let basic = format!("user-a:{SECRET}");
    let unbound = broker(host, None, Arc::clone(&audit)).await?;
    let (input, secret_use) = proposal(&unbound, &["-u", &basic, &uri]).await?;
    for (name, binding) in [
        ("no-catalog", None),
        (
            "other-username",
            Some((SecretSinkKind::HttpBasic, Some("user-b"))),
        ),
        ("other-sink", Some((SecretSinkKind::HttpBearer, None))),
    ] {
        let broker = broker(host, binding, Arc::clone(&audit)).await?;
        let result = broker
            .invoke(
                &context("allowed-caller")?,
                None,
                None,
                request(
                    &format!("secret-denied-{name}"),
                    input.clone(),
                    secret_use.clone(),
                )?,
                AssetInputs::default(),
            )
            .await
            .unwrap();
        assert_eq!(result.result.outcome, InvocationOutcome::Denied, "{name}");
        assert_eq!(
            result.result.error.as_deref(),
            Some("secret-denied"),
            "{name}"
        );
    }
    let records = serde_json::to_string(&audit.records()).unwrap();
    assert!(!records.contains("drn-secret-never-visible"));
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_late_echo_in_buffered_response_reaches_neither_stdout_nor_audit() -> TestResult {
    let (host, server) = mock_late_echo()?;
    let audit = Arc::new(InMemoryAuditLog::new(16).unwrap());
    let broker = broker(
        &host,
        Some((SecretSinkKind::HttpBearer, None)),
        Arc::clone(&audit),
    )
    .await?;
    let uri = format!("http://{host}{PATH}");
    let (input, secret_use) = proposal(&broker, &["--oauth2-bearer", SECRET, &uri]).await?;
    let (assets, mut stdout) = streams()?;
    let result = broker
        .invoke(
            &context("allowed-caller")?,
            None,
            None,
            request("secret-late-echo", input, secret_use)?,
            assets,
        )
        .await
        .unwrap();
    let mut bytes = Vec::new();
    stdout.read_to_end(&mut bytes).unwrap();
    assert_eq!(
        result.result.outcome,
        InvocationOutcome::Failed,
        "{:?}",
        result.result.error
    );
    assert!(
        bytes.is_empty(),
        "buffered send must not emit a clean prefix on refusal"
    );
    assert!(
        server
            .request(Duration::from_secs(5))?
            .starts_with(format!("GET {PATH}").as_bytes())
    );
    let records = serde_json::to_string(&audit.records()).unwrap();
    assert!(!records.contains("drn-secret-never-visible"));
    assert!(!records.contains("dXNlci1hOmRybi1zZWNyZXQtbmV2ZXItdmlzaWJsZQ=="));
    Ok(())
}
/// Proposes `credential` and then GETs `PATH` under the permit and an exact binding for `sink`.
/// It returns the request the loopback upstream received.
async fn granted_request(
    sink: SecretSinkKind,
    username: Option<&str>,
    credential: [&str; 2],
) -> TestResult<String> {
    let (host, server) = mock_http()?;
    let audit = Arc::new(InMemoryAuditLog::new(16)?);
    let broker = broker(&host, Some((sink, username)), audit).await?;
    let uri = format!("http://{host}{PATH}");
    let (input, secret_use) = proposal(&broker, &[credential[0], credential[1], &uri]).await?;
    let (assets, _stdout) = streams()?;
    let result = broker
        .invoke(
            &context("allowed-caller")?,
            None,
            None,
            request("secret-granted", input, secret_use)?,
            assets,
        )
        .await?;
    assert_eq!(
        result.result.outcome,
        InvocationOutcome::Succeeded,
        "{:?}",
        result.result.error
    );
    let wire = String::from_utf8(server.request(Duration::from_secs(5))?)?;
    Ok(wire)
}
fn authorization_lines(wire: &str) -> Vec<&str> {
    wire.split("\r\n")
        .filter(|line| line.to_ascii_lowercase().starts_with("authorization:"))
        .collect()
}
/// Runs `credential` under the permit and an exact binding for `sink` against a listener that
/// must never be dialled, and returns the guest's refusal.
async fn refused_before_http(
    sink: SecretSinkKind,
    username: Option<&str>,
    credential: [&str; 2],
) -> TestResult<(String, String)> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    listener.set_nonblocking(true)?;
    let host = listener.local_addr()?.to_string();
    let audit = Arc::new(InMemoryAuditLog::new(16)?);
    let broker = broker(&host, Some((sink, username)), audit).await?;
    let words = [
        credential[0],
        credential[1],
        &format!("http://{host}{PATH}"),
    ]
    .map(str::to_owned);
    let refused = broker
        .run_command(
            &context("allowed-caller")?,
            None,
            None,
            "curl",
            &words,
            false,
        )
        .await?;
    let CommandRunOutcome::Failed { error } = refused else {
        return Err(format!("expected the fixed credential refusal, got {refused:?}").into());
    };
    assert!(matches!(listener.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock));
    Ok((error.code, error.message))
}
#[tokio::test(flavor = "multi_thread")]
async fn bearer_forms_propose_the_same_get_and_login() -> TestResult {
    let host = "127.0.0.1:9";
    let broker = broker(host, None, Arc::new(InMemoryAuditLog::new(16)?)).await?;
    let uri = format!("http://{host}{PATH}");
    let plain = proposal(&broker, &["-H", "Accept: text/plain", &uri]).await?;
    let expected = (
        plain.0,
        Some(SecretUseProposal::HttpBearer {
            secret: SECRET.parse()?,
        }),
    );
    for [flag, value] in [
        ["--oauth2-bearer", SECRET],
        ["--secret", SECRET],
        ["-H", &format!("Authorization: Bearer {SECRET}")],
        ["--header", &format!("aUtHoRiZaTiOn: bEaReR {SECRET}")],
    ] {
        let actual = proposal(&broker, &[flag, value, "-H", "Accept: text/plain", &uri]).await?;
        assert_eq!(actual, expected);
    }
    Ok(())
}
#[tokio::test(flavor = "multi_thread")]
async fn bearer_forms_send_exactly_one_authorization_header() -> TestResult {
    for credential in [
        ["--oauth2-bearer", SECRET],
        ["--secret", SECRET],
        ["-H", &format!("Authorization: Bearer {SECRET}")],
    ] {
        let wire = granted_request(SecretSinkKind::HttpBearer, None, credential).await?;
        assert_eq!(
            authorization_lines(&wire),
            ["authorization: Bearer drn-secret-never-visible"]
        );
        assert!(!wire.contains(SECRET));
    }
    Ok(())
}
#[tokio::test(flavor = "multi_thread")]
async fn invalid_authorization_is_refused_without_echo_before_http() -> TestResult {
    for header in [
        "Authorization: Bearer abc123",
        "authorization: Basic drn:secret:curl/token",
        "Authorization: Bearer",
        "Authorization: Bearer drn:secret:curl/token extra",
    ] {
        let (code, message) =
            refused_before_http(SecretSinkKind::HttpBearer, None, ["-H", header]).await?;
        assert_eq!(code, "usage");
        assert_eq!(
            message,
            r#"curl: use -H "Authorization: Bearer drn:secret:api/token" with a login from curl --help"#
        );
    }
    Ok(())
}
#[tokio::test(flavor = "multi_thread")]
async fn basic_user_with_a_drn_secret_path_sends_exactly_one_authorization_header() -> TestResult {
    let basic = format!("user-a:{SECRET}");
    let wire = granted_request(SecretSinkKind::HttpBasic, Some("user-a"), ["-u", &basic]).await?;
    assert_eq!(
        authorization_lines(&wire),
        ["authorization: Basic dXNlci1hOmRybi1zZWNyZXQtbmV2ZXItdmlzaWJsZQ=="]
    );
    assert!(!wire.contains(SECRET));
    Ok(())
}
#[tokio::test(flavor = "multi_thread")]
async fn oauth2_bearer_with_the_legacy_authority_realm_spelling_is_refused_before_any_http()
-> TestResult {
    let refusal = refused_before_http(
        SecretSinkKind::HttpBearer,
        None,
        ["--oauth2-bearer", LEGACY_SECRET],
    )
    .await?;
    assert_eq!(
        (refusal.0.as_str(), refusal.1.as_str()),
        ("usage", "curl: --oauth2-bearer: value must be a bare DRN")
    );
    Ok(())
}
#[tokio::test(flavor = "multi_thread")]
async fn basic_user_with_the_legacy_authority_realm_spelling_is_refused_before_any_http()
-> TestResult {
    let basic = format!("user-a:{LEGACY_SECRET}");
    let refusal =
        refused_before_http(SecretSinkKind::HttpBasic, Some("user-a"), ["-u", &basic]).await?;
    assert_eq!(
        (refusal.0.as_str(), refusal.1.as_str()),
        ("usage", "curl: -u: value must name a bare DRN")
    );
    Ok(())
}
