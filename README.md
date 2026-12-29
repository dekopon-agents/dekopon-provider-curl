# dekopon-provider-curl

A production-bounded HTTP GET provider for
[Dekopon](https://github.com/dekopon-agents/dekopon) core 0.106.0, pinned to published crates.

| Manifest field | Value |
|---|---|
| Provider | `curl` |
| Capability | `curl.get` |
| Command word | `curl` |
| Effect / risk | `read-only` / `Medium` |

`Medium` is deliberate: the caller controls the complete path/query, fetched content can be
sensitive or adversarial, and broken upstreams can make GET stateful.

## Broker-only execution

The SDK-owned component imports `dekopon:http/client@1.1.0` and
`dekopon:stdio/streams@0.1.0`; it exports `describe`, typed `invoke`, and `run-command`.
It imports no WASI, asset, or other ambient interface and contains no HTTP stack. Only a separate
Dekopon broker links the import and supplies authorization, canonical URL handling, DNS validation
and pinning, response limits, and transport.

Any host that does not link that import—an empty Wasmtime linker, or any direct non-broker
host—refuses the component. That is expected, not an installation error. Configure the component in
`dekopon-brokerd` with the `curl` block in [`examples/broker.yaml`](examples/broker.yaml), which
holds the supported limits, and a separate Cedar grant from
[`examples/policies.cedar`](examples/policies.cedar). The broker's current per-request and host
resource limits remain authoritative. An agent may also have a login; see [Credentials](#credentials).

### Contract limitations

1. **Cedar cannot inspect URI path or query.** Granting `curl.get` for an authority grants every
   otherwise-permitted GET path/query on that authority. Use a dedicated authority when that is too
   broad. A secret-use binding is the narrower object: it does constrain path and query, but only
   for calls that carry the secret it names.
2. **Typed SDK input rejects duplicate raw JSON keys.** Direct deserialization into the
   closed input type refuses duplicates before invocation; unknown fields are also refused.

## Invocation

```json
{
  "uri": "https://api.example.com/v1/items?limit=10",
  "method": "GET",
  "headers": [
    {"name": "accept", "value": "application/json"},
    {"name": "if-none-match", "value": "\"abc\""}
  ]
}
```

Only `uri` is required. The closed input contract rejects unknown fields. `method`, when present,
must be exactly uppercase `GET`. At most 32 headers are accepted; names are 1–64 bytes, values are
at most 4,096 UTF-8 bytes, and aggregate accounted bytes (`name + value + 4`) are at most 16,384.
Names are ASCII HTTP tokens normalized lowercase, values contain no ASCII controls or DEL, and the
only caller names are:

- `accept`
- `accept-language`
- `cache-control`
- `if-modified-since`
- `if-none-match`
- `range`

The provider appends `user-agent: dekopon-provider-curl/<crate version>`. It sends one `GET`, an empty body,
ordered caller headers (including duplicates), then that User-Agent. It never retries.

URIs are at most 4,096 UTF-8 bytes with no ASCII whitespace/control, backslash, or fragment. They
must have a nonempty, unambiguous authority, no userinfo (including empty `@` and percent-encoded
authority forms), and no zero port. HTTPS is accepted. HTTP is accepted only for a literal IPv4 or
bracketed IPv6 loopback with an explicit nonzero port, for constrained loopback tests; production's
`allowPlaintextLoopback: false` still denies it authoritatively. The original bounded URI is passed
to the broker—this guest intentionally does not duplicate its WHATWG parser or authorization logic.

The guest sends one buffered HTTP request, checks status and the 262,144-byte body ceiling, then
writes the response body byte-for-byte to stdout; there is no JSON envelope, UTF-8 conversion, or
newline. Redirects (3xx) exit 0 and keep the body on stdout. The provider reports the status
and any `Location` on stderr without following it. A 304 instead says that the resource was
not modified and has no body.

HTTP statuses 400 and above exit 22 with **no body output**. For 429 and 503, stderr includes
the server's `Retry-After` in seconds or as a date. A 429 without it says to try again later.
When no answer comes, curl exits 6 when the host name does not resolve, 7 when the connection
fails, 28 when the request times out, and 35 when TLS fails, a bad certificate included.
Other broker HTTP failures exit 1. Oversized bodies produce a typed
`response-too-large` refusal with no body output. The broker's effective Pi GET/HEAD grant is 256 KiB, not its global
12 MiB ceiling; it also enforces response, request, time, and output limits and scans injected
credentials. The request bound remains 32,768 bytes. Large or streaming responses are not
supported: use an explicitly designed asset-backed provider instead of raising this grant.
If the stdout reader closes, the SDK returns status 141. A failed stdout write can leave a prefix.

Only `Location` and `Retry-After` appear in diagnostics. The provider preserves relative paths
and broker redactions. Before shortening a redirect, it replaces the entire login (username
and password) with `[redacted]`, including in destinations starting with `//`.
In both headers, each control character or Unicode line or paragraph separator becomes `�`
so the message stays on one line and adjacent fragments stay separate. The provider appends
`…` when it cuts `Location` at 4,096 characters or `Retry-After` at 64 characters.
The broker may shorten stderr further.
All response content is untrusted and can prompt-inject a model.

## Command word

Dekopon 0.15.0 deleted the shell's `curl` builtin and dropped `curl` from
`dekopon_core::RESERVED_COMMAND_WORDS`, so this provider claims the word outright. There is no
alias: `curlget`, which v0.2.0 used because the builtin held `curl`, is gone.

`run-command` is a pure parser; Dekopon links imports into a disabled resolution context and fails
the run if an import is touched. `argv` excludes `curl`:

```text
curl [-s|-S|<short bundle containing only s/S>]
     [--silent|--show-error]
     [-X GET|--request GET]
     [-H "Name: value"|--header "Name: value"]...
     [-H @-|--header @-]
     [--secret DRN|--oauth2-bearer DRN|-u USER:DRN|--user USER:DRN]
     URL
curl -h|--help
```

Quiet flags are documented no-ops because structured execution has no progress meter. Method values
are separate, case-insensitive `GET`, normalized uppercase, and may appear once. Headers are
separate values, split at the first colon, trimmed around name/value, and preserve later colons,
order, and duplicates. An inline `Authorization` header selects a [login](#credentials).
Exactly one URL, at most 70 argv entries, at most 24,576 bytes for
argv **plus raw piped headers combined**, and at most 32 headers are accepted. The proposal
carries its argv byte count; authorized invocation reads at most the remaining budget plus one
byte to detect overflow, counting CRLF and missing final terminators exactly.

`-H @-` reads headers from the piped value, one `Name: value` per line, blank lines skipped, in
place of one argv header. That is upstream curl's `@-` spelling, and it is the only stdin this
provider has a use for: `curl.get` is bodyless by construction, so `-d @-` has nothing to fill. The
pipe is read **only at authorized invoke**, never during proposal parsing. A second `@-`, absent
pipe, or zero-byte piped input is a usage error; invalid piped headers never make an HTTP call.

`-h`/`--help` renders SDK/clap help on standard output at status 0. Attached values,
`--flag=value`, `@file` for any file other than `-`, and unlisted options are usage errors
(status 2); SDK/clap renders help and unknown long options, while declined parsed arguments
carry a fixed `usage` failure message:

```text
usage: curl [-sS] [-X GET] [-H "Name: value"|-H @-]...
            [--secret DRN|--oauth2-bearer DRN|-u USER:DRN] URL
try 'curl --help'
```

Neither rendering nor a declined proposal grants authority.

## Credentials

An agent sends no login unless the broker's owner gives it one, in `agents.<agent>.credentials` in
`broker.yaml`. Either form needs an owner-authored binding in the secret map:

- **Default**, `curl: ["drn:secret:api/token"]`: every `curl` call the agent makes carries it, with
  no flag and no `secret.use` statement to write. A call outside the binding is denied, not sent
  without the login.
- **Pick**, `curl: {pick: ["drn:secret:api/token"]}`: the caller names it with a flag below, and
  the owner also writes a `secret.use` Cedar statement.

Choose at most one login per command. Use a public `drn:secret:<path>` from `curl --help`.
Never paste a token. These three commands select the same bearer login.

```sh
curl -H "Authorization: Bearer drn:secret:api/token" https://api.example.com/v1/thing
curl --secret drn:secret:api/token https://api.example.com/v1/thing
curl --oauth2-bearer drn:secret:api/token https://api.example.com/v1/thing
```

The header form works only with inline `-H` or `--header`. Both `Authorization` and `Bearer`
are case-insensitive. Piped headers and direct `curl.get` input cannot set `Authorization`.
For Basic authentication, use `-u` or `--user` with `USER:DRN`.

```sh
curl -u userA:drn:secret:api/password https://api.example.com/v1/thing
```

The DRN travels in the proposal's `secretUse` field. The login adds no header to the invocation
input. For a picked login, the broker requires both a `secret.use` Cedar statement for that exact
DRN, capability, provider, and sink, and an owner-authored binding fixing the sink, Basic username,
hosts, methods, paths, query, and injection count. Only then does it resolve the secret and write the `Authorization`
header at the native HTTP boundary. A DRN the owner never bound, a sink or username the binding
does not name, or a destination outside it is `secret-denied` before any HTTP call.

No secret byte ever exists inside this component: it proposes a name and the broker decides.
`authorization` stays off the caller-header allowlist, so the guest cannot send that header under
any argv, and the broker putting it there is the only way it reaches the wire. A refusal naming a
credential flag is a fixed sentence that never echoes the value, because that is exactly where a
real token lands when one is pasted by mistake. What this does not change: a grant for an authority
still covers every GET path and query this provider can send there without a login, so a binding is
narrower than the capability and never wider, and an authenticated response is as untrusted as any
other.

## Explicit non-goals

This provider is not general curl and intentionally provides none of the following:

- methods other than GET, HEAD, `-G`, request bodies, data, forms, or uploads (so no `-d @-`);
- following redirects, waiting, retries, or follow-up calls;
- a login with no owner-authored binding, cookies, caller-supplied authorization headers, or any
  token field in the invocation input;
- proxies or environment proxy inheritance;
- output files, `@file` input from anything but the pipe, config files, filesystem access,
  subprocesses, or libcurl;
- compression negotiation, decompression, content decoding, or archive handling;
- TLS bypass, custom CA/client certificates, or plaintext non-loopback HTTP;
- caller-controlled Host, User-Agent, authorization, hop-by-hop, or arbitrary extension headers;
- progress output, general curl exit-code emulation (except 6, 7, 22, 28, 35 and closed-pipe 141), formatting, or raw wire response headers;
- path/query-aware Cedar policy, a second URL library for authorization, redirects-as-navigation,
  or a claim that GET is side-effect-free;
- WASI, sockets, JS interop, clocks, randomness, environment access, or network-dependent tests;
- sanitizing, trusting, interpreting, or prompt-safety-classifying fetched content;
- accepting duplicate raw JSON keys in the typed invocation input.

A login needs a binding because an arbitrary allowed path can reflect a broker-injected credential
in its response. Default or picked, it is refused unless an owner-authored binding already fixed
the sink, username, host, method, and path it may be sent to.

## Build and acceptance

The Rust toolchain and MSRV are both 1.98.1. CI and local builds using the current shared
workflows use wasm-tools 1.264.0. The SHA-pinned release workflow still uses wasm-tools 1.259.0.
The build targets only `wasm32-unknown-unknown`, componentizes,
validates, enforces 512 KiB, and writes a checksum sidecar; `wasm32-wasip2` is forbidden. Build,
lint, dependency-policy, and component checks all run through the shared
[`dekopon-agents/provider-workflows`](https://github.com/dekopon-agents/provider-workflows) CI
(`ci / validate`), which `.github/workflows/ci.yml` calls.

```console
cargo fmt --all --check
cargo check --locked --workspace --all-targets --all-features
cargo check --locked --target wasm32-unknown-unknown
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo deny --all-features check bans licenses sources advisories
../provider-workflows/build.sh
DEKOPON_PROVIDER_COMPONENT=$PWD/curl-provider.wasm cargo test --locked --workspace --all-features
```

Tests are native mocks or loopback-only broker fixtures. They never contact the public network.
Component tests require `DEKOPON_PROVIDER_COMPONENT` to point at the freshly built component.
If it is missing, they fail with a setup error. Generated Wasm, checksums, and `target/`
are ignored. Do not use `cargo clean` as routine hygiene.

See [`RELEASE.md`](RELEASE.md) for the tag-only release process.

## Distribution and license

Each `v<version>` tag publishes exactly three GitHub assets (`curl-provider.wasm`, its `.sha256`, and the
CycloneDX SBOM `curl-provider.cdx.json`), provenance and SBOM attestations, and one public one-layer OCI artifact at
`ghcr.io/dekopon-agents/provider-curl:<version>`. It does not publish to crates.io or create
`latest`. No repository, tag, release, or package is created by the implementation step itself.

The provider is MIT OR Apache-2.0, at your option. See `LICENSE-MIT` and `LICENSE-APACHE`. The
CycloneDX SBOM published as a release asset is the dependency-license record; the shipped closure
has no LGPL obligation.
