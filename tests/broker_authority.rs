//! Real-component broker policy and audit checks carried across the typed migration.
mod authority;
mod loopback;
mod support;
use authority::{capability, context, principal, request};
use dekopon_broker::{
    Broker, BrokerLimits, CapabilityRoute, ConstraintCatalog, ConstraintSet, IdentityDirectory,
    InMemoryAuditLog, PolicyEngine, PolicyWorld,
};
use dekopon_broker_host::{BrokerHostLimits, BrokerProviderRegistry, asset::AssetInputs};
use dekopon_capability::{EffectKind, ExecutionConstraints, HttpConstraints, InvocationOutcome};
use loopback::{serve, streams};
use serde_json::json;
use std::{
    io::{self, Read, Write},
    net::TcpStream,
    sync::Arc,
    time::Duration,
};
use support::{TestResult, component};

fn profile(authority: &str) -> ExecutionConstraints {
    ExecutionConstraints {
        timeout_ms: 10_000,
        http: Some(HttpConstraints {
            allowed_hosts: vec![authority.to_owned()],
            allowed_methods: vec!["GET".to_owned()],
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
#[test]
fn loopback_reports_errors_before_and_after_receiving_the_request() -> TestResult {
    let (host, server) = serve(|_| Ok(()))?;
    drop(TcpStream::connect(host)?);
    let error = server.request(Duration::from_secs(5)).unwrap_err();
    assert_eq!(
        error.downcast::<io::Error>()?.kind(),
        io::ErrorKind::UnexpectedEof
    );

    let (host, server) = serve(|_| Err(io::Error::other("fixture response failed")))?;
    TcpStream::connect(host)?.write_all(b"GET / HTTP/1.1\r\n\r\n")?;
    let error = server.request(Duration::from_secs(5)).unwrap_err();
    assert_eq!(error.to_string(), "fixture response failed");
    Ok(())
}
#[tokio::test(flavor = "multi_thread")]
async fn cedar_denies_before_http_and_exact_get_is_audited_without_payload() -> TestResult {
    let (authority, server) = serve(|stream| {
        stream.write_all(b"HTTP/1.1 200 OK\r\nX-Audit: response-secret\r\nContent-Length: 11\r\nConnection: close\r\n\r\nbody-secret")
    })?;
    let registry = BrokerProviderRegistry::load([component()?], BrokerHostLimits::default())
        .await
        .unwrap();
    let world = PolicyWorld::new(
        [principal("allowed-caller")?, principal("denied-caller")?],
        [(capability()?, "curl".parse().unwrap())],
    )
    .unwrap();
    let policy = r#"@id("caller-may-fetch") permit(
        principal == Dekopon::Principal::"allowed-caller",
        action == Dekopon::Action::"curl.get",
        resource == Dekopon::Provider::"curl"
    ) when { context.agent == "curl-test" && context.via == "gateway" };"#;
    let constraints = ConstraintSet {
        route: CapabilityRoute::Generic,
        egress_profile: None,
        provider: "curl".parse().unwrap(),
        effect: EffectKind::ReadOnly,
        risk: dekopon_core::RiskLevel::Medium,
        default_secret_use: None,
        constraints: profile(&authority),
    };
    let audit = Arc::new(InMemoryAuditLog::new(16).unwrap());
    let broker = Broker::new(
        registry,
        principal("broker-test")?,
        PolicyEngine::new(policy, &world).unwrap(),
        ConstraintCatalog::new([(capability()?, constraints)]).unwrap(),
        IdentityDirectory::empty(),
        Arc::clone(&audit),
        BrokerLimits::default(),
    )
    .unwrap();
    let denied = broker
        .invoke(
            &context("denied-caller")?,
            None,
            None,
            request(
                "cedar-denied",
                json!({"uri":format!("http://{authority}/denied-secret")}),
                None,
            )?,
            AssetInputs::default(),
        )
        .await
        .unwrap();
    assert_eq!(denied.result.outcome, InvocationOutcome::Denied);
    assert_eq!(denied.result.error.as_deref(), Some("policy-denied"));
    let (assets, mut peer) = streams()?;
    let allowed = broker
        .invoke(
            &context("allowed-caller")?,
            None,
            None,
            request(
                "cedar-allowed",
                json!({"uri":format!("http://{authority}/private-path?query-secret=yes"),
            "headers":[{"name":"accept","value":"header-secret"}]}),
                None,
            )?,
            assets,
        )
        .await
        .unwrap();
    assert_eq!(allowed.result.outcome, InvocationOutcome::Succeeded);
    let mut bytes = Vec::new();
    peer.read_to_end(&mut bytes).unwrap();
    assert_eq!(bytes, b"body-secret");
    let wire = server.request(Duration::from_secs(5))?;
    assert!(wire.starts_with(b"GET /private-path?query-secret=yes HTTP/1.1\r\n"));
    assert!(wire.ends_with(b"\r\n\r\n"), "GET has no body");
    let serialized = serde_json::to_string(&audit.records()).unwrap();
    assert!(serialized.contains(&authority));
    assert!(serialized.contains("GET"));
    for secret in [
        "denied-secret",
        "private-path",
        "query-secret",
        "header-secret",
        "response-secret",
        "body-secret",
    ] {
        assert!(!serialized.contains(secret), "audit leaked {secret}");
    }
    Ok(())
}
