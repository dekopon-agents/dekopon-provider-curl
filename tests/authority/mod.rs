use crate::support::TestResult;
use dekopon_broker::{AuthenticatedContext, InvocationRequest};
use dekopon_broker_protocol::TraceParent;
use dekopon_core::{Actor, CapabilityId, PrincipalId, SecretUseProposal};
use serde_json::Value;

pub fn capability() -> TestResult<CapabilityId> {
    Ok("curl.get".parse()?)
}

pub fn principal(value: &str) -> TestResult<PrincipalId> {
    Ok(value.parse()?)
}

pub fn context(value: &str) -> TestResult<AuthenticatedContext> {
    Ok(AuthenticatedContext::attested(
        principal(value)?,
        Actor::Agent {
            agent: "curl-test".parse()?,
        },
        principal("gateway")?,
        "drn:slack:user:t0123abc:u9xyz".parse()?,
    )?)
}

pub fn request(
    id: &str,
    input: Value,
    secret_use: Option<SecretUseProposal>,
) -> TestResult<InvocationRequest> {
    Ok(InvocationRequest {
        id: id.parse()?,
        capability: capability()?,
        trace_parent: TraceParent::new([7; 16], [3; 8], 1)?,
        secret_use,
        input,
    })
}
