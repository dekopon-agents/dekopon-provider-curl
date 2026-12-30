# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.13.0] - 2026-12-30

- Keep curl’s starter install local and check existing provider sets separately (#31)

## [0.12.0] - 2026-12-30

- Make the README the curl setup guide and correct Cedar path filtering (#30)

## [0.11.0] - 2026-12-29

- Report curl redirects and retry delays while hiding logins across URL schemes (#29)

## [0.10.0] - 2026-12-28

- Accept bearer DRNs in curl Authorization headers and --secret (#28)

## [0.9.0] - 2026-12-28

- Propagate curl header construction errors before sending requests (#27)

## [0.8.0] - 2026-12-26

- Make the example broker settings load on today's broker (#24)
- Follow the shared workflows at main (#25)
- Release from main, without a pull request (#26)

## [0.7.0] - 2026-12-23

### Changed

- A request that gets no answer says why, with upstream curl's words and exit status: `curl: (6) Could not resolve host`, `curl: (7) Failed to connect` or `curl: (35) TLS connect error`. Any other unlisted broker failure still exits 1 and now names its code, such as `broker HTTP request failed (protocol)`.

## [0.6.3] - 2026-12-06

### Changed

- Update the SDK and test harness to Dekopon 0.106.0 and patched Wasmtime.
- Build release components with wasm-tools 1.264.0.

## [0.6.2] - 2026-11-03

### Changed

- `--oauth2-bearer` and `-u USER:` take a secret DRN spelled `drn:secret:<path>` and refuse the legacy `drn:<authority>:secret:<realm>:<path>` spelling; a mixed-case path is proposed lowercased.
- An input that fails its schema is refused with a field-level message, such as `invalid input: uri: missing field`.
- Pin the provider SDK and carried dekopon crates exactly to 0.83.0 without changing the WIT imports or exports.
- Pin the native test harness's tokio dependency to 1.53.3.

## [0.6.1] - 2026-10-08

### Changed

- Add a repository contact to the fixed versioned User-Agent sent on every broker-authorized GET; callers still cannot override it.
- Pin the provider SDK, testkit, and carried core crates exactly to 0.36.0 without changing the WIT imports or exports.

## [0.6.0] - 2026-10-04

### Changed

- Pin core SDK, testkit, and broker crates to 0.33.0; return to HTTP client 1.1.0 buffered `send` without new imports.
- Bound response bodies to the effective 256 KiB Pi GET/HEAD grant and refuse oversized bodies before stdout; large/streaming responses require a different asset-backed provider.

## [0.5.0] - 2026-10-03

### Changed

- Move to provider SDK 0.31.0 with typed invocation and broker-owned stdio streaming; preserve bounded GET authority and credential handling.
- Pin published core crates exactly at 0.31.0 for the release.

## [0.4.0] - 2026-09-20

### Changed

- Move to provider SDK 0.18.0 and HTTP interface 1.1.0; caller behavior is unchanged.
