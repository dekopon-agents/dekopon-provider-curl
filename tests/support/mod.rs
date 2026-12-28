use std::path::PathBuf;

pub type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

pub fn component() -> TestResult<PathBuf> {
    std::env::var_os("DEKOPON_PROVIDER_COMPONENT")
        .map(PathBuf::from)
        .ok_or_else(|| "DEKOPON_PROVIDER_COMPONENT must point to a freshly built component".into())
}
