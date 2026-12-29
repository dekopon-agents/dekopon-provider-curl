//! Migrated pre-K argv, schema, and credential boundary assertions.
use dekopon_curl_provider::Curl;
use dekopon_provider_sdk::{CommandRunOutcome, SecretUseProposal, provider};
use serde_json::{Value, json};

fn command(words: &[&str], piped: bool) -> CommandRunOutcome {
    provider::command::<Curl>(
        &words.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>(),
        piped,
    )
}
fn input(words: &[&str], piped: bool) -> Result<Value, String> {
    let CommandRunOutcome::Proposed {
        capability,
        input,
        secret_use,
    } = command(words, piped)
    else {
        return Err(format!("proposal expected: {words:?}"));
    };
    assert_eq!(capability.as_str(), "curl.get");
    assert!(secret_use.is_none());
    Ok(input)
}
fn usage(words: &[&str], piped: bool) -> Result<(), String> {
    match command(words, piped) {
        CommandRunOutcome::Failed { error } => {
            assert_eq!(error.code, "usage");
            assert!(!error.message.is_empty());
        }
        CommandRunOutcome::Rendered {
            stdout,
            stderr,
            status,
        } => {
            assert_eq!(status, 2);
            assert!(stdout.is_empty());
            assert!(!stderr.is_empty());
        }
        other => return Err(format!("{words:?}: unexpected {other:?}")),
    }
    Ok(())
}
#[test]
fn help_invalid_argv_and_missing_url_are_rendered_by_clap() -> Result<(), String> {
    for flag in ["--help", "-h"] {
        let CommandRunOutcome::Rendered {
            stdout,
            stderr,
            status,
        } = command(&[flag], false)
        else {
            panic!("help {flag}")
        };
        assert_eq!(status, 0);
        assert!(stderr.is_empty());
        assert!(stdout.contains("bodyless HTTP GET"));
        assert!(stdout.contains("A redirect prints its Location on stderr. Exit 22: the server refused, and stderr says how long to wait if it said. Exit 28: time ran out."));
        for name in [
            "accept",
            "accept-language",
            "cache-control",
            "if-modified-since",
            "if-none-match",
            "range",
            "--oauth2-bearer",
            "--secret DRN",
            r#"curl -H "Authorization: Bearer drn:secret:api/token" https://api.example.com/v1/thing"#,
            "--user",
        ] {
            assert!(stdout.contains(name), "help omitted {name}");
        }
    }
    for words in [
        vec![],
        vec!["--definitely-not-an-option", "https://example.com"],
    ] {
        let CommandRunOutcome::Rendered {
            stdout,
            stderr,
            status,
        } = command(&words, false)
        else {
            panic!("clap must render {words:?}")
        };
        assert_eq!(status, 2);
        assert!(stdout.is_empty());
        assert!(stderr.contains("Usage:"));
    }
    usage(&["-s"], false)?;
    usage(&["https://one.example", "https://two.example"], false)?;
    Ok(())
}
#[test]
fn all_old_supported_get_and_quiet_spellings_normalize() -> Result<(), String> {
    for words in [
        vec!["-s", "https://example.com"],
        vec!["-S", "https://example.com"],
        vec!["-sSSss", "https://example.com"],
        vec!["--silent", "--show-error", "https://example.com"],
        vec!["-X", "get", "https://example.com"],
        vec!["--request", "GeT", "https://example.com"],
    ] {
        assert_eq!(input(&words, false)?["method"], "GET", "{words:?}");
    }
    assert_eq!(
        input(&["https://example.com"], false)?["headers"],
        json!([])
    );
    Ok(())
}
#[test]
fn header_lines_split_once_trim_preserve_order_and_duplicate_names() -> Result<(), String> {
    let value = input(
        &[
            "-H",
            " Accept : text/plain:version=1 ",
            "--header",
            "Accept: application/json",
            "https://example.com",
        ],
        false,
    )?;
    assert_eq!(
        value["headers"],
        json!([
            {"name":"Accept","value":"text/plain:version=1"},
            {"name":"Accept","value":"application/json"}
        ])
    );
    assert_eq!(
        input(&["-H", "Accept: --help", "https://example.com"], false)?["headers"][0]["value"],
        "--help"
    );
    let CommandRunOutcome::Failed { error } =
        command(&["-H", " : value", "https://example.com"], false)
    else {
        return Err("expected an empty header name refusal".into());
    };
    assert_eq!(error.code, "usage");
    assert_eq!(error.message, "curl: a header name isn't valid");
    for args in [
        vec!["-H", "missing-colon", "https://example.com"],
        vec!["-H", "@headers.txt", "https://example.com"],
    ] {
        usage(&args, false)?;
    }
    Ok(())
}
#[test]
fn stdin_marker_is_proposed_once_without_pre_authorization_reads() -> Result<(), String> {
    let proposal = input(
        &[
            "-H",
            "Accept: first",
            "-H",
            "@-",
            "-H",
            "Range: bytes=0-9",
            "https://example.com",
        ],
        true,
    )?;
    assert_eq!(
        proposal["headers"],
        json!([{"name":"Accept","value":"first"},{"name":"Range","value":"bytes=0-9"}])
    );
    assert_eq!(proposal["stdin_header_index"], 1);
    usage(&["-H", "@-", "https://example.com"], false)?;
    usage(&["-H", "@-", "-H", "@-", "https://example.com"], true)?;
    assert_eq!(input(&["https://example.com"], true)?["headers"], json!([]));
    Ok(())
}
#[test]
fn unlisted_options_and_non_get_methods_remain_refused() -> Result<(), String> {
    for option in [
        "-G",
        "-I",
        "-L",
        "-f",
        "--data",
        "--data-binary",
        "--head",
        "--location",
        "--fail",
        "--retry",
        "--cookie",
        "--proxy",
        "--output",
        "--upload-file",
        "--config",
        "--compressed",
        "--insecure",
        "--netrc",
        "--anyauth",
        "--digest",
        "-XGET",
        "--request=POST",
        "--header=Accept:x",
        "--silent=true",
        "--hel",
    ] {
        usage(&[option, "https://example.com"], false)?;
    }
    for method in ["POST", "HEAD", "DELETE"] {
        usage(&["-X", method, "https://example.com"], false)?;
    }
    usage(&["-X", "GET", "-X", "GET", "https://example.com"], false)?;
    Ok(())
}
#[test]
fn credential_flags_name_only_public_drns_and_do_not_enter_input() -> Result<(), String> {
    const DRN: &str = "drn:secret:curl/token";
    let plain = input(&["https://example.com/a"], false)?;
    for (words, basic) in [
        (vec!["--oauth2-bearer", DRN, "https://example.com/a"], false),
        (
            vec![
                "-u",
                "user-a:drn:secret:curl/token",
                "https://example.com/a",
            ],
            true,
        ),
    ] {
        let CommandRunOutcome::Proposed {
            input, secret_use, ..
        } = command(&words, false)
        else {
            panic!("secret proposal")
        };
        assert_eq!(input, plain);
        assert!(!input.to_string().contains(DRN));
        match secret_use.unwrap() {
            SecretUseProposal::HttpBearer { secret } if !basic => assert_eq!(secret.as_str(), DRN),
            SecretUseProposal::HttpBasic { secret, username } if basic => {
                assert_eq!(secret.as_str(), DRN);
                assert_eq!(username, "user-a");
            }
            other => panic!("wrong secret use {other:?}"),
        }
    }
    for bad in [
        "${drn:secret:curl/token}",
        "drn:secret:curl//token",
        "drn:com.xrl:secret:test:curl/token",
        "not-a-drn",
        "secret-sentinel-never-return",
    ] {
        for flag in ["--oauth2-bearer", "--secret"] {
            let CommandRunOutcome::Failed { error } =
                command(&[flag, bad, "https://example.com"], false)
            else {
                panic!("expected invalid DRN refusal for {flag}");
            };
            assert_eq!(error.code, "usage");
            assert!(error.message.contains(flag));
            assert!(!error.message.contains(bad), "refusal echoed credential");
        }
    }
    for bad in ["", "user a\u{7f}", "user\na", "user-a".repeat(100).as_str()] {
        let user = format!("{bad}:{DRN}");
        usage(&["-u", &user, "https://example.com"], false)?;
    }
    Ok(())
}
#[test]
fn any_two_logins_are_refused_in_either_order() {
    let logins = [
        ["--oauth2-bearer", "drn:secret:curl/token"],
        ["--secret", "drn:secret:other/token"],
        ["-H", "Authorization: Bearer drn:secret:curl/token"],
        ["--header", "authorization: bearer drn:secret:other/token"],
        ["-u", "user-a:drn:secret:curl/password"],
        ["--user", "user-a:drn:secret:other/password"],
    ];
    for [first, a] in logins {
        for [second, b] in logins {
            let words = [first, a, second, b, "https://example.com"];
            let CommandRunOutcome::Failed { error } = command(&words, false) else {
                panic!("expected duplicate login refusal for {first} and {second}");
            };
            assert_eq!(error.code, "usage");
            assert_eq!(error.message, "curl: at most one credential flag");
        }
    }
}
#[test]
fn an_uppercase_secret_path_is_proposed_folded_to_lowercase() {
    let CommandRunOutcome::Proposed { secret_use, .. } = command(
        &[
            "--oauth2-bearer",
            "drn:secret:Curl/Token",
            "https://example.com/a",
        ],
        false,
    ) else {
        panic!("folded secret proposal")
    };
    let Some(SecretUseProposal::HttpBearer { secret }) = secret_use else {
        panic!("bearer secret use")
    };
    assert_eq!(secret.as_str(), "drn:secret:curl/token");
}
#[test]
fn command_arg_header_and_byte_limits_remain_bounded() -> Result<(), String> {
    let many = vec!["-s"; 71];
    let mut argv = many;
    argv.push("https://example.com");
    usage(&argv, false)?;
    let mut headers = Vec::new();
    for _ in 0..32 {
        headers.extend(["-H", "Accept: x"]);
    }
    headers.push("https://example.com");
    assert_eq!(
        input(&headers, false)?["headers"].as_array().unwrap().len(),
        32
    );
    headers.splice(0..0, ["-H", "Accept: x"]);
    let CommandRunOutcome::Failed { error } = command(&headers, false) else {
        return Err("expected a refusal for the 33rd header".into());
    };
    assert_eq!(error.code, "usage");
    assert_eq!(error.message, "curl: at most 32 headers");
    let long = "u".repeat(24_577);
    usage(&[&long], false)?;
    Ok(())
}
#[test]
fn schema_is_closed_and_advertises_input_limits() {
    let schema = &provider::manifest::<Curl>().unwrap().capabilities[0].input_schema;
    assert_eq!(schema["additionalProperties"], false);
    assert_eq!(schema["properties"]["uri"]["minLength"], 1);
    assert_eq!(schema["properties"]["uri"]["maxLength"], 4096);
    assert_eq!(schema["properties"]["headers"]["maxItems"], 32);
    assert_eq!(
        schema["properties"]["headers"]["items"]["additionalProperties"],
        false
    );
    assert_eq!(
        schema["properties"]["headers"]["items"]["properties"]["name"]["maxLength"],
        64
    );
    assert_eq!(
        schema["properties"]["headers"]["items"]["properties"]["value"]["maxLength"],
        4096
    );
}
