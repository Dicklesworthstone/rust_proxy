//! Basic E2E tests for rust_proxy CLI operations.
//!
//! Tests the fundamental CLI commands without daemon functionality.

use crate::common::assertions::*;
use crate::common::fixtures;
use crate::common::mock_proxy::{MockBehavior, MockProxy};
use crate::common::TestHarness;
use anyhow::Context as _;

fn doctor_test_tool(directory: &std::path::Path, program: &str, body: &str) -> anyhow::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let path = directory.join(program);
    std::fs::write(&path, format!("#!/bin/sh\n{body}"))?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))?;
    Ok(())
}

fn doctor_test_tools(harness: &TestHarness) -> anyhow::Result<std::path::PathBuf> {
    let directory = harness.temp_dir.path().join("doctor-tools");
    std::fs::create_dir_all(&directory)?;
    for (program, version) in [
        ("iptables", "iptables v1.8.11 (legacy)"),
        ("iptables-restore", "iptables-restore v1.8.11 (legacy)"),
        ("ipset", "ipset v7.22"),
    ] {
        doctor_test_tool(
            &directory,
            program,
            &format!("printf '%s\\n' '{version}'\n"),
        )?;
    }
    Ok(directory)
}

async fn doctor_test_run(
    harness: &TestHarness,
    tools: &std::path::Path,
    config_path: &std::path::Path,
) -> anyhow::Result<(std::process::Output, serde_json::Value)> {
    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_rust_proxy"));
    command
        .args(["doctor", "--offline", "--json"])
        .env("RUST_PROXY_CONFIG", config_path)
        .env("RUST_PROXY_STATE_DIR", &harness.state_dir)
        .env("PATH", tools)
        .env_remove("RUST_PROXY_OUTPUT_FORMAT")
        .env_remove("TOON_DEFAULT_FORMAT")
        .kill_on_drop(true);
    let output = tokio::time::timeout(std::time::Duration::from_secs(10), command.output())
        .await
        .context("doctor exceeded its independent process watchdog")??;
    cli_8bnf_clean_output(&output);
    let report = serde_json::from_slice(&output.stdout).with_context(|| {
        format!(
            "doctor did not return a JSON report: {}",
            String::from_utf8_lossy(&output.stderr)
        )
    })?;
    Ok((output, report))
}

#[tokio::test]
async fn doctor_validates_semantics_and_preserves_setup_warnings() -> anyhow::Result<()> {
    let harness = TestHarness::new().await?;
    let tools = doctor_test_tools(&harness)?;
    let valid = cli_8bnf_config(&harness)?;
    std::fs::write(&harness.config_path, toml::to_string(&valid)?)?;
    let (output, report) = doctor_test_run(&harness, &tools, &harness.config_path).await?;
    assert!(output.status.success(), "{report}");
    assert_eq!(report["healthy"], true);

    let mut warning = valid.clone();
    warning.as_table_mut().unwrap().remove("active_proxy");
    std::fs::write(&harness.config_path, toml::to_string(&warning)?)?;
    let (output, report) = doctor_test_run(&harness, &tools, &harness.config_path).await?;
    assert!(output.status.success(), "{report}");
    assert_eq!(report["healthy"], true);
    assert!(report["checks"].as_array().unwrap().iter().any(|check| {
        check["status"] == "warning"
            && check["message"]
                .as_str()
                .unwrap_or_default()
                .contains("No active proxy")
    }));

    let mut invalid = valid;
    invalid["settings"]["listen_port"] = 0.into();
    invalid["settings"]
        .as_table_mut()
        .context("doctor settings fixture")?
        .insert("health_check_interval_secs".into(), 0.into());
    let duplicate = invalid["proxies"][0].clone();
    invalid["proxies"].as_array_mut().unwrap().push(duplicate);
    std::fs::write(&harness.config_path, toml::to_string(&invalid)?)?;
    let (output, report) = doctor_test_run(&harness, &tools, &harness.config_path).await?;
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(report["healthy"], false);
    let checks = report["checks"].as_array().unwrap();
    let validation = checks
        .iter()
        .find(|check| check["name"] == "Config Validation")
        .context("missing configuration validation check")?;
    assert_eq!(validation["status"], "error");
    let message = validation["message"].as_str().unwrap();
    for expected in [
        "listen_port cannot be 0",
        "health_check_interval_secs cannot be 0",
        "Duplicate proxy ID",
    ] {
        assert!(message.contains(expected), "{message}");
    }
    assert!(checks.iter().all(|check| check["name"] != "Listen Port"));
    Ok(())
}

#[tokio::test]
async fn doctor_missing_config_is_not_validated_as_defaults() -> anyhow::Result<()> {
    let harness = TestHarness::new().await?;
    let tools = doctor_test_tools(&harness)?;
    let missing = harness.temp_dir.path().join("missing-doctor-config.toml");
    let (output, report) = doctor_test_run(&harness, &tools, &missing).await?;
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(report["healthy"], false);
    let checks = report["checks"].as_array().unwrap();
    assert!(checks
        .iter()
        .any(|check| { check["name"] == "Config Validation" && check["status"] == "error" }));
    assert!(checks.iter().all(|check| check["name"] != "Listen Port"));
    assert!(!missing.exists());
    Ok(())
}

#[tokio::test]
async fn doctor_write_probe_preserves_existing_paths_and_symlink_targets() -> anyhow::Result<()> {
    let harness = TestHarness::new().await?;
    let tools = doctor_test_tools(&harness)?;
    std::fs::write(
        &harness.config_path,
        toml::to_string(&cli_8bnf_config(&harness)?)?,
    )?;
    let protected = harness.temp_dir.path().join("operator-data");
    let contents = b"operator data must survive a diagnostic probe";
    std::fs::write(&protected, contents)?;
    let existing = harness.state_dir.join(".doctor_test");
    std::os::unix::fs::symlink(&protected, &existing)?;
    let entries = || -> std::io::Result<Vec<std::ffi::OsString>> {
        let mut names = std::fs::read_dir(&harness.state_dir)?
            .map(|entry| entry.map(|entry| entry.file_name()))
            .collect::<std::io::Result<Vec<_>>>()?;
        names.sort();
        Ok(names)
    };
    let before = entries()?;
    for _ in 0..2 {
        let (output, report) = doctor_test_run(&harness, &tools, &harness.config_path).await?;
        assert!(output.status.success(), "{report}");
        assert!(report["checks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|check| { check["name"] == "State Directory" && check["status"] == "ok" }));
        assert_eq!(std::fs::read(&protected)?, contents);
        assert!(std::fs::symlink_metadata(&existing)?
            .file_type()
            .is_symlink());
        assert_eq!(entries()?, before);
    }
    Ok(())
}

#[tokio::test]
async fn doctor_bounds_stalled_and_noisy_dependency_processes() -> anyhow::Result<()> {
    for (script, expected) in [
        ("exec /bin/sleep 6\n", "timed out"),
        (
            "while :; do printf '%s' '0123456789abcdef0123456789abcdef'; done\n",
            "capture limit",
        ),
        (
            "while :; do printf '%s' '0123456789abcdef0123456789abcdef' >&2; done\n",
            "capture limit",
        ),
    ] {
        let harness = TestHarness::new().await?;
        let tools = doctor_test_tools(&harness)?;
        std::fs::write(
            &harness.config_path,
            toml::to_string(&cli_8bnf_config(&harness)?)?,
        )?;
        doctor_test_tool(&tools, "ipset", script)?;
        let started = std::time::Instant::now();
        let (output, report) = doctor_test_run(&harness, &tools, &harness.config_path).await?;
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
        assert_eq!(output.status.code(), Some(1));
        assert_eq!(report["healthy"], false);
        let check = report["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|check| check["name"] == "ipset")
            .context("missing ipset dependency result")?;
        assert_eq!(check["status"], "error");
        assert!(
            check["message"].as_str().unwrap().contains(expected),
            "{check}"
        );
        assert!(output.stdout.len() < 64 * 1024);
    }
    Ok(())
}

fn cli_8bnf_config(harness: &TestHarness) -> anyhow::Result<toml::Value> {
    let mut config: toml::Value = toml::from_str(&fixtures::single_proxy_config(
        harness.listen_port(),
        "http://127.0.0.1:12345",
    ))?;
    // Custom targets use the real Simple string variant. A detailed target
    // without a provider is valid TOML but not a valid AppConfig.
    config["targets"] = vec![toml::Value::String("example.invalid".into())].into();
    Ok(config)
}

fn cli_8bnf_run(
    harness: &TestHarness,
    args: &[&str],
    environment: &[(&str, &str)],
) -> anyhow::Result<std::process::Output> {
    let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_rust_proxy"));
    command
        .args(args)
        .env("RUST_PROXY_CONFIG", &harness.config_path)
        .env("RUST_PROXY_STATE_DIR", &harness.state_dir)
        .env_remove("RUST_PROXY_OUTPUT_FORMAT")
        .env_remove("TOON_DEFAULT_FORMAT");
    for (key, value) in environment {
        command.env(key, value);
    }
    let output = command.output()?;
    // --nocapture retains the actual child streams in the invoking Cargo log;
    // capture does not turn missing/failed execution into a successful result.
    eprintln!(
        "CLI 8bnf {args:?}: status {}\nstdout:\n{}\nstderr:\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(output)
}

fn cli_8bnf_clean_output(output: &std::process::Output) {
    for (name, bytes) in [("stdout", &output.stdout), ("stderr", &output.stderr)] {
        assert!(!bytes.contains(&0x1b), "ANSI escape in {name}");
        let text = String::from_utf8_lossy(bytes);
        for markup in ["[bold", "[/bold", "[red]", "[/red]", "[green]", "[/green]"] {
            assert!(!text.contains(markup), "terminal markup in {name}");
        }
    }
}

fn cli_8bnf_machine(
    output: &std::process::Output,
    format: &str,
) -> anyhow::Result<serde_json::Value> {
    cli_8bnf_clean_output(output);
    if format == "toon" {
        return Ok(toon_rust::try_decode(std::str::from_utf8(&output.stdout)?, None)?.into());
    }
    let value = serde_json::from_slice(&output.stdout)?;
    // The original acceptance explicitly names jq as the downstream consumer.
    // Check the complete bytes with both parsers; no prefix/tail is discarded.
    let mut jq = std::process::Command::new("jq")
        .args(["-e", "."])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()?;
    {
        let mut stdin = jq
            .stdin
            .take()
            .ok_or_else(|| anyhow::anyhow!("jq stdin missing"))?;
        std::io::Write::write_all(&mut stdin, &output.stdout)?;
    }
    let parsed = jq.wait_with_output()?;
    assert!(
        parsed.status.success(),
        "jq rejected CLI JSON: {}",
        String::from_utf8_lossy(&parsed.stderr)
    );
    Ok(value)
}

fn cli_8bnf_failure(
    output: &std::process::Output,
    format: &str,
    command: &str,
) -> anyhow::Result<serde_json::Value> {
    assert_eq!(output.status.code(), Some(1));
    let payload = cli_8bnf_machine(output, format)?;
    let message = payload["error"]["message"]
        .as_str()
        .context("command failure is missing its message")?;
    assert!(!message.is_empty());
    let mut error = serde_json::json!({
        "code": "command_failed",
        "message": message,
    });
    if let Some(causes) = payload["error"].get("causes") {
        let causes = causes.as_array().context("error causes must be an array")?;
        assert!(!causes.is_empty(), "empty error causes must be omitted");
        for cause in causes {
            assert!(cause.as_str().is_some_and(|cause| !cause.is_empty()));
        }
        error["causes"] = causes.clone().into();
    }
    // Reject additional fields or a second generic error merged into TOON.
    assert_eq!(
        payload,
        serde_json::json!({"ok": false, "command": command, "error": error})
    );
    Ok(payload)
}

async fn operational_tty_run(
    harness: &TestHarness,
    args: &[&str],
    environment: &[(&str, &str)],
) -> anyhow::Result<std::process::Output> {
    use std::io::{IsTerminal, Read};
    use std::os::fd::{AsRawFd, FromRawFd};

    let mut master = -1;
    let mut slave = -1;
    let size = libc::winsize {
        ws_row: 40,
        ws_col: 200,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // SAFETY: openpty writes two descriptors and reads the initialized size;
    // the optional name and termios pointers are null.
    if unsafe {
        libc::openpty(
            &mut master,
            &mut slave,
            std::ptr::null_mut(),
            std::ptr::null(),
            &size,
        )
    } == -1
    {
        return Err(std::io::Error::last_os_error()).context("open test pseudoterminal");
    }
    // SAFETY: openpty returned distinct, owned descriptors. These Files close
    // them on every error path and after the child and reader finish.
    let master = unsafe { std::fs::File::from_raw_fd(master) };
    let slave = unsafe { std::fs::File::from_raw_fd(slave) };
    assert!(slave.is_terminal());
    for file in [&master, &slave] {
        // Do not leak a duplicate slave into the child: it would prevent the
        // reader from observing EOF after stdout closes.
        if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } == -1 {
            return Err(std::io::Error::last_os_error()).context("isolate test PTY descriptors");
        }
    }
    if unsafe { libc::fcntl(master.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) } == -1 {
        return Err(std::io::Error::last_os_error()).context("make test PTY nonblocking");
    }
    let master = tokio::io::unix::AsyncFd::new(master)?;
    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_rust_proxy"));
    command
        .args(args)
        .env("RUST_PROXY_CONFIG", &harness.config_path)
        .env("RUST_PROXY_STATE_DIR", &harness.state_dir)
        .env("TERM", "xterm-256color")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::from(slave))
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    for key in [
        "CI",
        "GITHUB_ACTIONS",
        "CLAUDE_CODE",
        "CODEX_CLI",
        "NO_COLOR",
        "RUST_PROXY_OUTPUT_FORMAT",
        "TOON_DEFAULT_FORMAT",
    ] {
        command.env_remove(key);
    }
    for (key, value) in environment {
        command.env(key, value);
    }
    let child = command.spawn()?;
    drop(command);
    let read_stdout = async {
        let mut stdout = Vec::new();
        let mut buffer = [0; 4096];
        loop {
            let mut ready = master.readable().await?;
            match ready.try_io(|fd| fd.get_ref().read(&mut buffer)) {
                Ok(Ok(0)) => break,
                Ok(Ok(count)) => stdout.extend_from_slice(&buffer[..count]),
                // Linux PTYs report EIO when the last slave closes.
                Ok(Err(error)) if error.raw_os_error() == Some(libc::EIO) => break,
                Ok(Err(error)) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Ok(Err(error)) => return Err(error),
                Err(_) => continue,
            }
        }
        Ok(stdout)
    };
    let (mut output, stdout) = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        tokio::try_join!(child.wait_with_output(), read_stdout)
    })
    .await
    .context("terminal operation exceeded its independent process watchdog")??;
    output.stdout = stdout;
    assert!(
        output.status.success(),
        "PTY {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(output)
}

#[tokio::test]
async fn operational_machine_real_terminal_preserves_human_output_and_explicit_json(
) -> anyhow::Result<()> {
    for explicit_json in [false, true] {
        let harness = TestHarness::new().await?;
        let data = harness.temp_dir.path().join("tty-completion-data");
        let environment = [("XDG_DATA_HOME", data.to_str().unwrap())];
        let flags = if explicit_json {
            vec!["--json"]
        } else {
            vec![]
        };
        let commands = [
            (vec!["init", "--force"], "initialized successfully"),
            (vec!["activate", "test-proxy"], "Activated proxy"),
            (
                vec!["deactivate", "--keep-rules"],
                "Kept the current routing configuration and firewall rules.",
            ),
            (vec!["service", "install", "--dry-run"], "Would verify"),
            (
                vec!["completions", "install", "--shell", "bash", "--dry-run"],
                "Would install Bash completions",
            ),
        ];
        let mut saved = Vec::new();
        for (index, (mut args, expected_human)) in commands.into_iter().enumerate() {
            args.extend(flags.iter().copied());
            let output = operational_tty_run(&harness, &args, &environment).await?;
            if explicit_json {
                let report = cli_8bnf_machine(&output, "json")?;
                assert_eq!(report["ok"], true);
                match index {
                    0 => assert_eq!(report["created"], true),
                    1 => {
                        assert_eq!(report["result"], "saved");
                        assert_eq!(report["active_proxy"], "test-proxy");
                    }
                    2 => {
                        assert_eq!(report["result"], "kept");
                        assert_eq!(report["saved"], false);
                    }
                    3 | 4 => assert_eq!(report["dry_run"], true),
                    _ => unreachable!(),
                }
            } else {
                let text = std::str::from_utf8(&output.stdout)?;
                assert!(text.contains(expected_human), "{args:?}: {text}");
                assert!(serde_json::from_slice::<serde_json::Value>(&output.stdout).is_err());
            }
            match index {
                0 => {
                    let initialized: toml::Value =
                        toml::from_str(&std::fs::read_to_string(&harness.config_path)?)?;
                    assert!(initialized.get("settings").is_some());
                    let mut config = cli_8bnf_config(&harness)?;
                    config.as_table_mut().unwrap().remove("active_proxy");
                    config["settings"]
                        .as_table_mut()
                        .context("terminal test settings")?
                        .insert("routing_enabled".into(), false.into());
                    std::fs::write(&harness.config_path, toml::to_string(&config)?)?;
                }
                1 => {
                    saved = std::fs::read(&harness.config_path)?;
                    let config: toml::Value = toml::from_str(std::str::from_utf8(&saved)?)?;
                    assert_eq!(config["active_proxy"].as_str(), Some("test-proxy"));
                    assert_eq!(config["settings"]["routing_enabled"].as_bool(), Some(true));
                    let state: serde_json::Value = serde_json::from_slice(&std::fs::read(
                        harness.state_dir.join("state.json"),
                    )?)?;
                    assert!(state["proxies"]["test-proxy"]["activated_at"].is_string());
                }
                _ => assert_eq!(std::fs::read(&harness.config_path)?, saved),
            }
            assert!(!harness.state_dir.join("runtime.json").exists());
            assert!(!data.exists(), "completion preview created a directory");
        }
    }
    Ok(())
}

#[tokio::test]
async fn operational_machine_service_generate_accepts_non_utf8_output_paths() -> anyhow::Result<()>
{
    use std::os::unix::ffi::OsStringExt;

    let harness = TestHarness::new().await?;
    let filename = std::ffi::OsString::from_vec(b"generated-\xff.service".to_vec());
    let unit_path = harness.temp_dir.path().join(filename);
    let generated = std::process::Command::new(env!("CARGO_BIN_EXE_rust_proxy"))
        .args(["service", "generate", "--output"])
        .arg(&unit_path)
        .arg("--json")
        .env("RUST_PROXY_CONFIG", &harness.config_path)
        .env("RUST_PROXY_STATE_DIR", &harness.state_dir)
        .env_remove("RUST_PROXY_OUTPUT_FORMAT")
        .env_remove("TOON_DEFAULT_FORMAT")
        .output()?;
    assert!(
        generated.status.success(),
        "{}",
        String::from_utf8_lossy(&generated.stderr)
    );
    let report = cli_8bnf_machine(&generated, "json")?;
    assert_eq!(report["ok"], true);
    assert_eq!(report["operation"], "service_generate");
    assert_eq!(report["unit_path"], unit_path.display().to_string());
    assert_eq!(report["installed"], false);
    // The output acknowledgement may use a display representation, but the
    // generated unit must exist at the exact original non-UTF-8 filename.
    let unit = std::fs::read_to_string(&unit_path)?;
    assert!(unit.contains("[Service]"));
    assert!(unit.contains("ExecStart="));
    Ok(())
}

#[tokio::test]
async fn operational_machine_mutations_report_saved_intent_in_each_format() -> anyhow::Result<()> {
    for (flags, environment, format) in [
        (vec![], vec![], "json"),
        (vec!["--json"], vec![], "json"),
        (vec!["--format", "toon"], vec![], "toon"),
        (vec![], vec![("RUST_PROXY_OUTPUT_FORMAT", "toon")], "toon"),
        (
            vec!["--format", "json"],
            vec![("RUST_PROXY_OUTPUT_FORMAT", "toon")],
            "json",
        ),
    ] {
        let harness = TestHarness::new().await?;
        let run = |mut args: Vec<&str>| -> anyhow::Result<serde_json::Value> {
            args.extend(flags.iter().copied());
            let result = cli_8bnf_run(&harness, &args, &environment)?;
            assert!(result.status.success(), "{args:?}: {result:?}");
            cli_8bnf_machine(&result, format)
        };
        let initialized = run(vec!["init", "--force"])?;
        assert_eq!(initialized["ok"], true);
        assert_eq!(initialized["created"], true);
        assert_eq!(
            initialized["config_path"],
            harness.config_path.to_str().unwrap()
        );
        let repeated = run(vec!["init"])?;
        assert_eq!(repeated["created"], false);

        let added = run(vec![
            "proxy",
            "add",
            "machine-proxy",
            "http://127.0.0.1:12345",
        ])?;
        assert_eq!(added["added"], true);
        let target = run(vec!["targets", "add", "Private.Example."])?;
        assert_eq!(target["ok"], true);
        assert_eq!(target["added"], true);
        assert_eq!(target["domain"], "private.example");
        assert!(target["provider"].is_null());
        let removed = run(vec!["targets", "remove", "PRIVATE.EXAMPLE"])?;
        assert_eq!(removed["ok"], true);
        assert_eq!(removed["removed"], true);
        assert_eq!(removed["domain"], "private.example");

        let activated = run(vec!["activate", "machine-proxy"])?;
        assert_eq!(activated["ok"], true);
        assert_eq!(activated["result"], "saved");
        assert_eq!(activated["active_proxy"], "machine-proxy");
        assert_eq!(activated["routing_enabled"], true);
        assert_eq!(activated["daemon_requested"], false);
        assert!(activated.get("applied").is_none());
        assert!(!harness.state_dir.join("runtime.json").exists());
        let saved = std::fs::read(&harness.config_path)?;
        let mut config: toml::Value = toml::from_str(std::str::from_utf8(&saved)?)?;
        assert_eq!(config["active_proxy"].as_str(), Some("machine-proxy"));
        let state: serde_json::Value =
            serde_json::from_slice(&std::fs::read(harness.state_dir.join("state.json"))?)?;
        assert!(state["proxies"]["machine-proxy"]["activated_at"].is_string());

        let kept = run(vec!["deactivate", "--keep-rules"])?;
        assert_eq!(kept["result"], "kept");
        assert_eq!(kept["saved"], false);
        assert_eq!(kept["firewall"]["inspected"], false);
        assert_eq!(kept["after"]["active_proxy"], "machine-proxy");
        assert_eq!(std::fs::read(&harness.config_path)?, saved);

        // Balanced routing can clear its preferred proxy without disabling
        // routing. Its response must describe that real saved transition.
        config["settings"]["load_balance_strategy"] = "round_robin".into();
        std::fs::write(&harness.config_path, toml::to_string(&config)?)?;
        let cleared = run(vec!["deactivate", "--keep-rules"])?;
        assert_eq!(cleared["saved"], true);
        assert_eq!(cleared["before"]["active_proxy"], "machine-proxy");
        assert!(cleared["after"]["active_proxy"].is_null());
        assert_eq!(cleared["after"]["routing_enabled"], true);
        assert_eq!(cleared["firewall"]["action"], "kept");
        let config: toml::Value = toml::from_str(&std::fs::read_to_string(&harness.config_path)?)?;
        assert!(config.get("active_proxy").is_none());
        assert_eq!(config["settings"]["routing_enabled"].as_bool(), Some(true));
    }
    Ok(())
}

#[tokio::test]
async fn operational_machine_selection_rejects_prompting_before_mutation() -> anyhow::Result<()> {
    let harness = TestHarness::new().await?;
    std::fs::write(
        &harness.config_path,
        toml::to_string(&cli_8bnf_config(&harness)?)?,
    )?;
    let original = std::fs::read(&harness.config_path)?;
    for (flags, format) in [
        (vec![], "json"),
        (vec!["--json"], "json"),
        (vec!["--format", "toon"], "toon"),
    ] {
        let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_rust_proxy"));
        command
            .args(["activate", "--select"])
            .args(flags)
            .env("RUST_PROXY_CONFIG", &harness.config_path)
            .env("RUST_PROXY_STATE_DIR", &harness.state_dir)
            .env_remove("RUST_PROXY_OUTPUT_FORMAT")
            .env_remove("TOON_DEFAULT_FORMAT")
            .kill_on_drop(true);
        let result = tokio::time::timeout(std::time::Duration::from_secs(5), command.output())
            .await
            .context("machine selection waited for an interactive response")??;
        let failure = cli_8bnf_failure(&result, format, "activate")?;
        assert_eq!(
            failure["error"],
            serde_json::json!({
                "code": "command_failed",
                "message": "Interactive selection requires a terminal and human output; pass a proxy ID when piping or using --json/--format",
            })
        );
        assert!(String::from_utf8_lossy(&result.stderr).contains("pass a proxy ID"));
        assert_eq!(std::fs::read(&harness.config_path)?, original);
        assert!(!harness.state_dir.join("state.json").exists());
    }
    Ok(())
}

#[tokio::test]
async fn operational_failures_report_exact_machine_envelopes_without_mutation() -> anyhow::Result<()>
{
    let harness = TestHarness::new().await?;
    std::fs::write(
        &harness.config_path,
        toml::to_string(&cli_8bnf_config(&harness)?)?,
    )?;
    let original = std::fs::read(&harness.config_path)?;
    for (flags, format) in [
        (vec![], "json"),
        (vec!["--json"], "json"),
        (vec!["--format", "toon"], "toon"),
    ] {
        for (mut args, command, message) in [
            (
                vec!["proxy", "remove", "missing"],
                "proxy remove",
                "Proxy not found: missing",
            ),
            (
                vec!["proxy", "update", "missing", "--weight", "2"],
                "proxy update",
                "Proxy not found: missing",
            ),
            (
                vec!["proxy", "add", "test-proxy", "http://127.0.0.1:12345"],
                "proxy add",
                "Proxy ID already exists: test-proxy",
            ),
            (
                vec!["proxy", "add", "invalid", "localhost:0"],
                "proxy add",
                "Proxy port must be greater than zero",
            ),
            (
                vec!["targets", "remove", "missing.invalid"],
                "targets remove",
                "Target not found: missing.invalid",
            ),
            (
                vec!["targets", "add", "EXAMPLE.INVALID."],
                "targets add",
                "Target already exists: example.invalid",
            ),
        ] {
            args.extend(flags.iter().copied());
            let output = cli_8bnf_run(&harness, &args, &[])?;
            let failure = cli_8bnf_failure(&output, format, command)?;
            assert_eq!(
                failure["error"],
                serde_json::json!({"code": "command_failed", "message": message})
            );
            assert!(String::from_utf8_lossy(&output.stderr).contains(message));
            assert_eq!(std::fs::read(&harness.config_path)?, original);
            assert!(!harness.state_dir.join("state.json").exists());
        }
    }
    Ok(())
}

#[tokio::test]
async fn operational_config_failures_report_causes_without_credential_source_lines(
) -> anyhow::Result<()> {
    let harness = TestHarness::new().await?;
    let invalid = "[[proxies]]\nid = \"broken\"\nurl = \"http://failure-private-user:failure-private-password@broken\n";
    std::fs::write(&harness.config_path, invalid)?;
    let directory = harness.temp_dir.path().join("config-is-directory");
    std::fs::create_dir(&directory)?;
    for format in ["json", "toon"] {
        let output = cli_8bnf_run(&harness, &["list", "--format", format], &[])?;
        let failure = cli_8bnf_failure(&output, format, "list")?;
        assert!(failure["error"]["message"]
            .as_str()
            .unwrap()
            .starts_with("Failed parsing config "));
        assert!(failure["error"].get("causes").is_none());
        for bytes in [&output.stdout, &output.stderr] {
            let text = String::from_utf8_lossy(bytes);
            for secret in ["failure-private-user", "failure-private-password"] {
                assert!(
                    !text.contains(secret),
                    "configuration failure exposed a credential"
                );
            }
        }
        assert_eq!(std::fs::read_to_string(&harness.config_path)?, invalid);

        let output = cli_8bnf_run(
            &harness,
            &[
                "--config",
                directory.to_str().unwrap(),
                "proxy",
                "list",
                "--format",
                format,
            ],
            &[],
        )?;
        let failure = cli_8bnf_failure(&output, format, "proxy list")?;
        assert_eq!(
            failure["error"],
            serde_json::json!({
                "code": "command_failed",
                "message": format!("Failed reading config {}", directory.display()),
                "causes": ["Configuration must be a regular file"],
            })
        );
        assert_eq!(std::fs::read_dir(&directory)?.count(), 0);
    }
    Ok(())
}

#[tokio::test]
async fn operational_failure_formats_preserve_precedence_and_quiet() -> anyhow::Result<()> {
    let harness = TestHarness::new().await?;
    let original = std::fs::read(&harness.config_path)?;
    for environment in [vec![], vec![("RUST_PROXY_OUTPUT_FORMAT", "toon")]] {
        let quiet = cli_8bnf_run(
            &harness,
            &["--config", "", "check", "--quiet"],
            &environment,
        )?;
        assert_eq!(quiet.status.code(), Some(1));
        assert!(quiet.stdout.is_empty());
        assert!(String::from_utf8_lossy(&quiet.stderr)
            .contains("--config must name a configuration file"));
        cli_8bnf_clean_output(&quiet);
    }
    for (flags, environment, format) in [
        (vec!["--json"], vec![], "json"),
        (vec!["--format", "toon"], vec![], "toon"),
        (
            vec!["--json"],
            vec![("RUST_PROXY_OUTPUT_FORMAT", "toon")],
            "toon",
        ),
        (
            vec!["--format", "json"],
            vec![("RUST_PROXY_OUTPUT_FORMAT", "toon")],
            "json",
        ),
        (
            vec!["--json"],
            vec![("TOON_DEFAULT_FORMAT", "toon")],
            "toon",
        ),
    ] {
        let mut args = vec!["--state-dir", "", "check", "--quiet"];
        args.extend(flags);
        let output = cli_8bnf_run(&harness, &args, &environment)?;
        let failure = cli_8bnf_failure(&output, format, "check")?;
        assert_eq!(
            failure["error"],
            serde_json::json!({
                "code": "command_failed",
                "message": "--state-dir must name a state directory",
            })
        );
    }
    assert_eq!(std::fs::read(&harness.config_path)?, original);
    assert!(!harness.state_dir.join("state.json").exists());
    Ok(())
}

#[tokio::test]
async fn operational_machine_diagnostics_and_reload_errors_keep_structured_results(
) -> anyhow::Result<()> {
    let harness = TestHarness::new().await?;
    let tools = doctor_test_tools(&harness)?;
    let original = std::fs::read(&harness.config_path)?;
    for (flags, format) in [
        (vec![], "json"),
        (vec!["--json"], "json"),
        (vec!["--format", "toon"], "toon"),
    ] {
        doctor_test_tool(&tools, "ipset", "printf '%s\\n' 'ipset v7.22'\n")?;
        let mut args = vec!["diagnose"];
        args.extend(flags.iter().copied());
        let ready = cli_8bnf_run(&harness, &args, &[("PATH", tools.to_str().unwrap())])?;
        assert!(ready.status.success());
        let ready = cli_8bnf_machine(&ready, format)?;
        assert_eq!(ready["dependencies_available"], true);
        assert_eq!(ready["checks"].as_array().unwrap().len(), 3);

        doctor_test_tool(&tools, "ipset", "exit 1\n")?;
        let missing = cli_8bnf_run(&harness, &args, &[("PATH", tools.to_str().unwrap())])?;
        // Diagnose retains its historical informational exit status. The
        // report must still expose failure; doctor provides a gating command.
        assert!(missing.status.success());
        let missing = cli_8bnf_machine(&missing, format)?;
        assert_eq!(missing["dependencies_available"], false);
        assert!(missing["checks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|check| { check["name"] == "ipset" && check["status"] == "error" }));

        let mut args = vec!["reload", "--wait", "--timeout-secs", "1"];
        args.extend(flags.iter().copied());
        let reload = cli_8bnf_run(&harness, &args, &[])?;
        assert_eq!(reload.status.code(), Some(1));
        let reload = cli_8bnf_machine(&reload, format)?;
        let reason = reload["reason"]
            .as_str()
            .context("missing reload failure reason")?;
        assert!(!reason.is_empty());
        assert_eq!(
            reload,
            serde_json::json!({
                "signal_sent": false,
                "result": "unconfirmed",
                "reason": reason,
            })
        );

        let mut args = vec!["trace", "http://127.0.0.1:8080/"];
        args.extend(flags.iter().copied());
        let trace = cli_8bnf_run(&harness, &args, &[])?;
        assert_eq!(trace.status.code(), Some(1));
        let trace = cli_8bnf_machine(&trace, format)?;
        let mut fields: Vec<_> = trace
            .as_object()
            .context("trace did not emit a diagnostic object")?
            .keys()
            .map(String::as_str)
            .collect();
        fields.sort_unstable();
        assert_eq!(
            fields,
            [
                "dns_error",
                "input",
                "proxy",
                "resolved_ips",
                "selection",
                "steps",
                "success",
                "target",
                "total_ms",
            ]
        );
        assert_eq!(trace["success"], false);
        assert_eq!(trace["resolved_ips"], serde_json::json!(["127.0.0.1"]));
        assert!(trace["dns_error"].is_null());
        assert!(trace["proxy"].is_null());
        assert_eq!(trace["steps"][0]["status"], "ok");
        assert_eq!(trace["steps"][1]["name"], "Proxy selection");
        assert_eq!(trace["steps"][1]["status"], "failed");
        assert_eq!(std::fs::read(&harness.config_path)?, original);
    }
    Ok(())
}

/// Offline validation/output contracts only; no daemon or kernel interception.
#[tokio::test]
async fn cli_8bnf_check_exact_exit_codes_and_json_payloads() -> anyhow::Result<()> {
    let harness = TestHarness::new().await?;
    let valid = cli_8bnf_config(&harness)?;
    std::fs::write(&harness.config_path, toml::to_string(&valid)?)?;
    let report = cli_8bnf_run(&harness, &["check", "--strict", "--json"], &[])?;
    assert_eq!(report.status.code(), Some(0));
    let payload = cli_8bnf_machine(&report, "json")?;
    assert_eq!(payload["valid"], true);
    assert_eq!(payload["summary"]["error_count"], 0);
    assert_eq!(payload["summary"]["warning_count"], 0);
    assert_eq!(payload["errors"], serde_json::json!([]));
    assert_eq!(payload["warnings"], serde_json::json!([]));

    let mut errors = valid.clone();
    errors["settings"]["listen_port"] = 0.into();
    std::fs::write(&harness.config_path, toml::to_string(&errors)?)?;
    let report = cli_8bnf_run(&harness, &["check", "--json"], &[])?;
    assert_eq!(report.status.code(), Some(1));
    let payload = cli_8bnf_machine(&report, "json")?;
    assert_eq!(payload["valid"], false);
    assert!(payload["errors"].as_array().unwrap().iter().any(|error| {
        error["category"] == "settings" && error["message"] == "listen_port cannot be 0"
    }));

    let mut warnings = valid.clone();
    warnings.as_table_mut().unwrap().remove("active_proxy");
    std::fs::write(&harness.config_path, toml::to_string(&warnings)?)?;
    for (args, expected) in [
        (vec!["check", "--json"], 0),
        (vec!["check", "--strict", "--json"], 2),
    ] {
        let report = cli_8bnf_run(&harness, &args, &[])?;
        assert_eq!(report.status.code(), Some(expected));
        let payload = cli_8bnf_machine(&report, "json")?;
        assert_eq!(payload["valid"], true);
        assert_eq!(payload["summary"]["error_count"], 0);
        assert_eq!(payload["summary"]["warning_count"], 1);
        assert_eq!(payload["warnings"][0]["category"], "active");
    }

    std::fs::write(&harness.config_path, "[[proxies]\n")?;
    let report = cli_8bnf_run(&harness, &["check", "--json"], &[])?;
    assert_eq!(report.status.code(), Some(3));
    let payload = cli_8bnf_machine(&report, "json")?;
    assert_eq!(payload["valid"], false);
    assert_eq!(payload["errors"][0]["category"], "file");
    assert_eq!(payload["warnings"], serde_json::json!([]));

    let missing = harness.temp_dir.path().join("never-created-config.toml");
    let report = cli_8bnf_run(
        &harness,
        &["check", "--json"],
        &[("RUST_PROXY_CONFIG", missing.to_str().unwrap())],
    )?;
    assert_eq!(report.status.code(), Some(3));
    let payload = cli_8bnf_machine(&report, "json")?;
    assert_eq!(payload["valid"], false);
    assert_eq!(payload["config_path"], missing.to_str().unwrap());
    Ok(())
}

#[tokio::test]
async fn cli_8bnf_check_format_and_environment_precedence() -> anyhow::Result<()> {
    let harness = TestHarness::new().await?;
    std::fs::write(
        &harness.config_path,
        toml::to_string(&cli_8bnf_config(&harness)?)?,
    )?;
    for (args, environment, format) in [
        (vec!["check", "--json"], vec![], "json"),
        (vec!["check", "--format", "json"], vec![], "json"),
        (vec!["check", "--format", "toon"], vec![], "toon"),
        (vec!["check", "--json", "--quiet"], vec![], "json"),
        (
            vec!["check", "--json"],
            vec![("RUST_PROXY_OUTPUT_FORMAT", "toon")],
            "toon",
        ),
        (
            vec!["check", "--json"],
            vec![("TOON_DEFAULT_FORMAT", "toon")],
            "toon",
        ),
        (
            vec!["check", "--json"],
            vec![
                ("RUST_PROXY_OUTPUT_FORMAT", "json"),
                ("TOON_DEFAULT_FORMAT", "toon"),
            ],
            "json",
        ),
        (
            vec!["check", "--format", "json"],
            vec![("RUST_PROXY_OUTPUT_FORMAT", "toon")],
            "json",
        ),
        (
            vec!["check", "--format", "toon"],
            vec![("RUST_PROXY_OUTPUT_FORMAT", "json")],
            "toon",
        ),
    ] {
        let output = cli_8bnf_run(&harness, &args, &environment)?;
        assert_eq!(output.status.code(), Some(0), "{args:?} {environment:?}");
        let payload = cli_8bnf_machine(&output, format)?;
        assert_eq!(payload["valid"], true);
        assert_eq!(payload["summary"]["error_count"].as_f64(), Some(0.0));
        assert_eq!(payload["summary"]["warning_count"].as_f64(), Some(0.0));
    }
    Ok(())
}

#[tokio::test]
async fn configured_routing_prediction_reports_real_address_exclusions() -> anyhow::Result<()> {
    let harness = TestHarness::new().await?;
    std::fs::write(
        &harness.config_path,
        r#"
active_proxy = "edge"
targets = ["192.0.2.40", "192.0.2.41", "localhost"]
[[proxies]]
id = "edge"
url = "http://192.0.2.40:3128"
[proxies.auth]
username_env = "RP_TEST_ONLY_SERVICE_USERNAME"
password_env = "RP_TEST_ONLY_SERVICE_PASSWORD"
"#,
    )?;
    for (target, expected, exclusion) in [
        ("192.0.2.40", false, Some("upstream:192.0.2.40")),
        ("localhost", false, Some("system:loopback")),
        ("192.0.2.41", true, None),
        ("192.0.2.42", false, None),
    ] {
        let output = harness.run_command(&["test", target, "--json"]);
        assert!(output.success, "{target}: {}", output.stderr);
        let report = output.json()?;
        assert_eq!(report["prediction_basis"], "configured_config_prediction");
        assert_eq!(report["would_proxy"], expected, "{report}");
        assert_eq!(report["kernel_verified"], false);
        let rows = report["configured_prediction"]["addresses"]
            .as_array()
            .unwrap();
        assert!(!rows.is_empty());
        for row in rows {
            assert_eq!(row["would_proxy"], expected);
            if let Some(source) = exclusion {
                assert!(row["exclusions"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|found| found["source"] == source));
            }
        }
    }
    Ok(())
}

#[tokio::test]
async fn cli_8bnf_no_dns_target_hit_miss_and_removal_are_predictions() -> anyhow::Result<()> {
    let harness = TestHarness::new().await?;
    std::fs::write(
        &harness.config_path,
        toml::to_string(&cli_8bnf_config(&harness)?)?,
    )?;
    for (url, domain, expected) in [
        ("https://EXAMPLE.invalid/v1/chat", "example.invalid", true),
        ("HTTPS://EXAMPLE.invalid/v1/chat", "example.invalid", true),
        ("example.invalid", "example.invalid", true),
        ("example.invalid:443", "example.invalid", true),
        ("excluded.invalid", "excluded.invalid", false),
        (
            "unlisted.example.invalid",
            "unlisted.example.invalid",
            false,
        ),
    ] {
        let output = cli_8bnf_run(&harness, &["test", url, "--no-dns", "--json"], &[])?;
        assert_eq!(output.status.code(), Some(0));
        let prediction = cli_8bnf_machine(&output, "json")?;
        assert_eq!(prediction["domain"], domain);
        assert_eq!(prediction["would_proxy"], expected);
        assert_eq!(
            prediction["routing_decision"]["domain_in_targets"],
            expected
        );
        assert_eq!(prediction["resolved_ips"], serde_json::json!([]));
        assert!(prediction["dns_error"].is_null());
        assert_eq!(
            prediction["routing_decision"]["provider_range_matches"],
            serde_json::json!([])
        );
        assert_eq!(prediction["active_proxy"]["id"], "test-proxy");
        // daemon_running is deliberately not interpreted as proof of identity
        // or active firewall interception: this command predicts configuration.
    }
    let removed = cli_8bnf_run(&harness, &["targets", "remove", "example.invalid"], &[])?;
    assert_eq!(removed.status.code(), Some(0));
    let output = cli_8bnf_run(
        &harness,
        &["test", "example.invalid", "--no-dns", "--json"],
        &[],
    )?;
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(cli_8bnf_machine(&output, "json")?["would_proxy"], false);
    Ok(())
}

#[tokio::test]
async fn cli_8bnf_verbose_machine_formats_and_environment_are_pure() -> anyhow::Result<()> {
    let harness = TestHarness::new().await?;
    std::fs::write(
        &harness.config_path,
        toml::to_string(&cli_8bnf_config(&harness)?)?,
    )?;
    for (flags, environment, format) in [
        (vec!["--json", "-v"], vec![], "json"),
        (vec!["--json", "--verbose"], vec![], "json"),
        (vec!["--format", "json", "-v"], vec![], "json"),
        (vec!["--format", "toon", "--verbose"], vec![], "toon"),
        (
            vec!["--json", "-v"],
            vec![("RUST_PROXY_OUTPUT_FORMAT", "toon")],
            "toon",
        ),
        (
            vec!["--json", "--verbose"],
            vec![("TOON_DEFAULT_FORMAT", "toon")],
            "toon",
        ),
        (
            vec!["--format", "json", "-v"],
            vec![("RUST_PROXY_OUTPUT_FORMAT", "toon")],
            "json",
        ),
    ] {
        for (domain, expected) in [("example.invalid", true), ("excluded.invalid", false)] {
            let mut args = vec!["test", domain, "--no-dns"];
            args.extend(flags.iter().copied());
            let output = cli_8bnf_run(&harness, &args, &environment)?;
            assert_eq!(output.status.code(), Some(0));
            let payload = cli_8bnf_machine(&output, format)?;
            assert_eq!(payload["domain"], domain);
            assert_eq!(payload["would_proxy"], expected);
            assert_eq!(payload["resolved_ips"], serde_json::json!([]));
        }
    }
    Ok(())
}

#[tokio::test]
async fn cli_8bnf_supported_quiet_preserves_exit_codes_and_plain_failures() -> anyhow::Result<()> {
    let harness = TestHarness::new().await?;
    let valid = cli_8bnf_config(&harness)?;
    std::fs::write(&harness.config_path, toml::to_string(&valid)?)?;
    let output = cli_8bnf_run(&harness, &["check", "--quiet"], &[])?;
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stdout.is_empty());
    assert!(output.stderr.is_empty());
    let mut warnings = valid.clone();
    warnings.as_table_mut().unwrap().remove("active_proxy");
    std::fs::write(&harness.config_path, toml::to_string(&warnings)?)?;
    let output = cli_8bnf_run(&harness, &["check", "--quiet"], &[])?;
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stdout.is_empty());
    assert!(output.stderr.is_empty());
    let output = cli_8bnf_run(&harness, &["check", "--strict", "--quiet"], &[])?;
    assert_eq!(output.status.code(), Some(2));
    cli_8bnf_clean_output(&output);
    assert!(String::from_utf8_lossy(&output.stdout).contains("No active proxy configured"));
    let mut errors = valid;
    errors["settings"]["listen_port"] = 0.into();
    std::fs::write(&harness.config_path, toml::to_string(&errors)?)?;
    let output = cli_8bnf_run(&harness, &["check", "--quiet"], &[])?;
    assert_eq!(output.status.code(), Some(1));
    cli_8bnf_clean_output(&output);
    assert!(String::from_utf8_lossy(&output.stdout).contains("listen_port cannot be 0"));
    std::fs::write(&harness.config_path, "[[proxies]\n")?;
    let output = cli_8bnf_run(&harness, &["check", "--quiet"], &[])?;
    assert_eq!(output.status.code(), Some(3));
    cli_8bnf_clean_output(&output);
    assert!(String::from_utf8_lossy(&output.stderr).contains("Failed to load configuration"));
    Ok(())
}

#[tokio::test]
async fn cli_8bnf_invalid_arguments_and_target_errors_are_explicit() -> anyhow::Result<()> {
    let harness = TestHarness::new().await?;
    std::fs::write(
        &harness.config_path,
        toml::to_string(&cli_8bnf_config(&harness)?)?,
    )?;
    let valid = cli_8bnf_run(&harness, &["check", "--strict", "--json"], &[])?;
    assert_eq!(valid.status.code(), Some(0));
    assert_eq!(cli_8bnf_machine(&valid, "json")?["valid"], true);
    for args in [
        vec!["check", "--json", "--not-a-supported-option"],
        vec!["check", "--verbose"],
        vec!["test", "example.invalid", "--json", "--quiet", "--no-dns"],
        vec!["test", "example.invalid", "--format", "yaml", "--no-dns"],
        vec!["test", "--json"],
    ] {
        let output = cli_8bnf_run(&harness, &args, &[])?;
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        cli_8bnf_clean_output(&output);
        assert!(output.stdout.is_empty());
        assert!(String::from_utf8_lossy(&output.stderr).contains("error:"));
    }
    for target in [
        "",
        "bad..invalid",
        "https://[invalid-host",
        "ftp://public-user:public-password@example.invalid/path",
    ] {
        let output = cli_8bnf_run(&harness, &["test", target, "--json", "--no-dns"], &[])?;
        assert_eq!(output.status.code(), Some(1), "invalid target {target:?}");
        let failure = cli_8bnf_failure(&output, "json", "test")?;
        assert!(failure["error"]["message"]
            .as_str()
            .unwrap()
            .contains("Invalid target domain"));
        assert!(String::from_utf8_lossy(&output.stderr).contains("Invalid target domain"));
        for secret in ["public-user", "public-password"] {
            assert!(!String::from_utf8_lossy(&output.stdout).contains(secret));
            assert!(!String::from_utf8_lossy(&output.stderr).contains(secret));
        }
    }
    Ok(())
}

#[tokio::test]
async fn cli_8bnf_config_credentials_never_enter_machine_reports() -> anyhow::Result<()> {
    let harness = TestHarness::new().await?;
    let mut config = cli_8bnf_config(&harness)?;
    config["proxies"][0]["url"] =
        "http://inline-user-secret:inline-password-secret@127.0.0.1:12345".into();
    let mut auth = toml::Table::new();
    auth.insert("username".into(), "config-user-secret".into());
    auth.insert("password".into(), "config-password-secret".into());
    auth.insert("username_env".into(), "CLI_8BNF_USER".into());
    auth.insert("password_env".into(), "CLI_8BNF_PASSWORD".into());
    config["proxies"][0]
        .as_table_mut()
        .unwrap()
        .insert("auth".into(), auth.into());
    std::fs::write(&harness.config_path, toml::to_string(&config)?)?;
    let before = std::fs::read(&harness.config_path)?;
    let credentials = [
        ("CLI_8BNF_USER", "environment-user-secret"),
        ("CLI_8BNF_PASSWORD", "environment-password-secret"),
    ];
    for (args, format) in [
        (vec!["check", "--json"], "json"),
        (vec!["check", "--format", "toon"], "toon"),
        (
            vec!["test", "example.invalid", "--no-dns", "--json", "-v"],
            "json",
        ),
        (
            vec![
                "test",
                "example.invalid",
                "--no-dns",
                "--format",
                "toon",
                "--verbose",
            ],
            "toon",
        ),
    ] {
        let output = cli_8bnf_run(&harness, &args, &credentials)?;
        assert_eq!(output.status.code(), Some(0));
        cli_8bnf_machine(&output, format)?;
        for secret in [
            "inline-user-secret",
            "inline-password-secret",
            "config-user-secret",
            "config-password-secret",
            "environment-user-secret",
            "environment-password-secret",
        ] {
            assert!(
                !String::from_utf8_lossy(&output.stdout).contains(secret),
                "stdout leaked {secret}"
            );
            assert!(
                !String::from_utf8_lossy(&output.stderr).contains(secret),
                "stderr leaked {secret}"
            );
        }
        assert_eq!(std::fs::read(&harness.config_path)?, before);
    }
    config["proxies"][0]["url"] =
        "http://inline-user-secret:inline-password-secret@bad host:12345".into();
    std::fs::write(&harness.config_path, toml::to_string(&config)?)?;
    let output = cli_8bnf_run(&harness, &["check", "--json"], &credentials)?;
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(cli_8bnf_machine(&output, "json")?["valid"], false);
    assert!(!String::from_utf8_lossy(&output.stdout).contains("inline-password-secret"));
    assert!(!String::from_utf8_lossy(&output.stderr).contains("inline-password-secret"));
    Ok(())
}

#[tokio::test]
async fn cli_8bnf_target_url_credentials_are_redacted_in_verbose_machine_output(
) -> anyhow::Result<()> {
    let harness = TestHarness::new().await?;
    std::fs::write(
        &harness.config_path,
        toml::to_string(&cli_8bnf_config(&harness)?)?,
    )?;
    let target = "https://client-user-secret:client-password-secret@example.invalid/path";
    for (flags, format) in [
        (vec!["--json", "-v"], "json"),
        (vec!["--format", "toon", "--verbose"], "toon"),
    ] {
        let mut args = vec!["test", target, "--no-dns"];
        args.extend(flags);
        let output = cli_8bnf_run(&harness, &args, &[])?;
        assert_eq!(output.status.code(), Some(0));
        let payload = cli_8bnf_machine(&output, format)?;
        assert_eq!(payload["domain"], "example.invalid");
        assert_eq!(payload["would_proxy"], true);
        for secret in ["client-user-secret", "client-password-secret"] {
            assert!(
                !String::from_utf8_lossy(&output.stdout).contains(secret),
                "stdout leaked {secret}"
            );
            assert!(
                !String::from_utf8_lossy(&output.stderr).contains(secret),
                "stderr leaked {secret}"
            );
        }
        assert!(payload["input"]
            .as_str()
            .unwrap()
            .contains("example.invalid/path"));
    }
    Ok(())
}

const IPV6_UPSTREAM_TARGET: &str = "198.51.100.42:443";
const IPV6_UPSTREAM_USER: &str = "ipv6-client-user";

fn ipv6_upstream_password() -> anyhow::Result<String> {
    use std::io::Read as _;
    let mut bytes = [0_u8; 16];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

#[derive(Debug, serde::Serialize)]
struct Ipv6UpstreamReceipt {
    request_line: String,
    peer: std::net::SocketAddr,
    authorized: bool,
    body: Vec<u8>,
}

async fn ipv6_upstream_headers(stream: &mut tokio::net::TcpStream) -> anyhow::Result<Vec<u8>> {
    use tokio::io::AsyncReadExt;
    let mut header = Vec::new();
    while !header.ends_with(b"\r\n\r\n") {
        anyhow::ensure!(
            header.len() < 16 * 1024,
            "IPv6 CONNECT header exceeded bound"
        );
        header.push(stream.read_u8().await?);
    }
    Ok(header)
}

/// A real loopback IPv6 CONNECT endpoint. It validates the request and Basic
/// token before opening an echo tunnel; wrong credentials receive a real 407.
/// This is transport proof through a local endpoint, never target NAT proof.
async fn ipv6_upstream_endpoint(
    log_path: std::path::PathBuf,
    connections: usize,
    password: &str,
) -> anyhow::Result<(
    std::net::SocketAddr,
    tokio::task::JoinHandle<anyhow::Result<Vec<Ipv6UpstreamReceipt>>>,
)> {
    use base64::Engine as _;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind((std::net::Ipv6Addr::LOCALHOST, 0)).await?;
    let address = listener.local_addr()?;
    assert!(address.is_ipv6());
    let expected_auth = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD
            .encode(format!("{IPV6_UPSTREAM_USER}:{password}"))
    );
    let task = tokio::spawn(async move {
        let mut receipts = Vec::new();
        for _ in 0..connections {
            let (mut stream, peer) = listener.accept().await?;
            assert_eq!(
                peer.ip(),
                std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)
            );
            let header = String::from_utf8(ipv6_upstream_headers(&mut stream).await?)?;
            let request_line = header
                .lines()
                .next()
                .context("missing CONNECT request")?
                .to_owned();
            let authorized =
                header
                    .lines()
                    .filter_map(|line| line.split_once(':'))
                    .any(|(name, value)| {
                        name.eq_ignore_ascii_case("Proxy-Authorization")
                            && value.trim() == expected_auth
                    });
            let mut receipt = Ipv6UpstreamReceipt {
                request_line,
                peer,
                authorized,
                body: Vec::new(),
            };
            if authorized
                && receipt.request_line == format!("CONNECT {IPV6_UPSTREAM_TARGET} HTTP/1.1")
            {
                stream
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await?;
                let mut buffer = [0; 4096];
                loop {
                    let read = stream.read(&mut buffer).await?;
                    if read == 0 {
                        break;
                    }
                    receipt.body.extend_from_slice(&buffer[..read]);
                    stream.write_all(&buffer[..read]).await?;
                }
            } else {
                stream.write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"ipv6-test\"\r\n\r\n").await?;
            }
            receipts.push(receipt);
            // Retain observations at the receiving endpoint, including any
            // successful direct control before a product assertion fails.
            std::fs::write(&log_path, serde_json::to_vec_pretty(&receipts)?)?;
        }
        Ok(receipts)
    });
    Ok((address, task))
}

fn ipv6_upstream_config(
    harness: &TestHarness,
    port: u16,
    password: &str,
) -> anyhow::Result<toml::Value> {
    let mut config = cli_8bnf_config(harness)?;
    config["proxies"][0]["url"] =
        format!("http://{IPV6_UPSTREAM_USER}:{password}@[::1]:{port}").into();
    config["settings"]
        .as_table_mut()
        .context("settings fixture")?
        .insert(
            "health_check_target".into(),
            format!("CONNECT {IPV6_UPSTREAM_TARGET}").into(),
        );
    Ok(config)
}

fn ipv6_upstream_cli(
    harness: &TestHarness,
    args: &[&str],
    password: &str,
) -> anyhow::Result<serde_json::Value> {
    use base64::Engine as _;
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_rust_proxy"))
        .args(args)
        .env("RUST_PROXY_CONFIG", &harness.config_path)
        .env("RUST_PROXY_STATE_DIR", &harness.state_dir)
        .env_remove("RUST_PROXY_OUTPUT_FORMAT")
        .env_remove("TOON_DEFAULT_FORMAT")
        .output()?;
    eprintln!(
        "IPv6 upstream CLI {args:?}: {}\nstdout:\n{}\nstderr:\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.status.code(), Some(0));
    let token = base64::engine::general_purpose::STANDARD
        .encode(format!("{IPV6_UPSTREAM_USER}:{password}"));
    for bytes in [&output.stdout, &output.stderr] {
        for secret in [IPV6_UPSTREAM_USER, password, token.as_str()] {
            assert!(
                !String::from_utf8_lossy(bytes).contains(secret),
                "CLI leaked {secret}"
            );
        }
    }
    cli_8bnf_machine(&output, "json")
}

fn ipv6_upstream_assert_authority(value: &serde_json::Value, port: u16) -> anyhow::Result<()> {
    let text = value.as_str().context("redacted IPv6 upstream URL")?;
    assert_eq!(text, format!("http://[::1]:{port}"));
    let parsed = url::Url::parse(text)?;
    assert_eq!(
        parsed.host(),
        Some(url::Host::Ipv6(std::net::Ipv6Addr::LOCALHOST))
    );
    assert_eq!(parsed.port(), Some(port));
    assert!(parsed.username().is_empty());
    assert!(parsed.password().is_none());
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ipv6_upstream_cli_connectivity_and_redacted_authorities_are_real() -> anyhow::Result<()> {
    use base64::Engine as _;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut harness = TestHarness::new().await?;
    harness.temp_dir.disable_cleanup(true);
    eprintln!("IPv6 CLI fixtures: {}", harness.temp_dir.path().display());
    let password = ipv6_upstream_password()?;
    let (address, endpoint) = ipv6_upstream_endpoint(
        harness.temp_dir.path().join("ipv6-cli-receipts.json"),
        4,
        &password,
    )
    .await?;
    let control_payload = b"independent-ipv6-connect-control";
    // Independent socket control discriminates an unavailable endpoint from
    // the product's bracketed-host lookup defect retained in the baseline log.
    let mut control = tokio::net::TcpStream::connect(address).await?;
    let token = base64::engine::general_purpose::STANDARD
        .encode(format!("{IPV6_UPSTREAM_USER}:{password}"));
    control.write_all(format!("CONNECT {IPV6_UPSTREAM_TARGET} HTTP/1.1\r\nProxy-Authorization: Basic {token}\r\n\r\n").as_bytes()).await?;
    assert!(ipv6_upstream_headers(&mut control)
        .await?
        .starts_with(b"HTTP/1.1 200 "));
    control.write_all(control_payload).await?;
    let mut echoed = vec![0; control_payload.len()];
    control.read_exact(&mut echoed).await?;
    assert_eq!(echoed, control_payload);
    control.shutdown().await?;
    drop(control);

    let mut config = ipv6_upstream_config(&harness, address.port(), &password)?;
    std::fs::write(&harness.config_path, toml::to_string(&config)?)?;
    let positive = ipv6_upstream_cli(
        &harness,
        &["check", "--test-connectivity", "--json"],
        &password,
    )?;
    assert_eq!(positive["valid"], true);
    assert_eq!(positive["connectivity"][0]["status"], "success");
    assert!(positive["connectivity"][0]["error"].is_null());
    assert!(positive["connectivity"][0]["latency_ms"].is_number());
    for args in [
        vec!["list", "--json"],
        vec!["test", "example.invalid", "--no-dns", "--json", "--verbose"],
    ] {
        let output = ipv6_upstream_cli(&harness, &args, &password)?;
        let redacted = if args[0] == "list" {
            &output["proxies"][0]["url"]
        } else {
            &output["active_proxy"]["url"]
        };
        ipv6_upstream_assert_authority(redacted, address.port())?;
    }
    config["proxies"][0]["url"] = format!(
        "http://{IPV6_UPSTREAM_USER}:{password}-wrong@[::1]:{}",
        address.port()
    )
    .into();
    std::fs::write(&harness.config_path, toml::to_string(&config)?)?;
    let denied = ipv6_upstream_cli(
        &harness,
        &["check", "--test-connectivity", "--json"],
        &password,
    )?;
    assert_eq!(denied["valid"], true);
    assert_eq!(denied["connectivity"][0]["status"], "auth_required");
    assert!(denied["connectivity"][0]["latency_ms"].is_null());
    std::fs::write(
        &harness.config_path,
        toml::to_string(&ipv6_upstream_config(&harness, address.port(), &password)?)?,
    )?;
    let recovered = ipv6_upstream_cli(
        &harness,
        &["check", "--test-connectivity", "--json"],
        &password,
    )?;
    assert_eq!(recovered["connectivity"][0]["status"], "success");
    let receipts = tokio::time::timeout(std::time::Duration::from_secs(5), endpoint).await???;
    assert_eq!(receipts.len(), 4);
    assert_eq!(receipts[0].body, control_payload);
    assert_eq!(
        receipts
            .iter()
            .map(|receipt| receipt.authorized)
            .collect::<Vec<_>>(),
        [true, true, false, true]
    );
    for receipt in &receipts {
        assert_eq!(
            receipt.request_line,
            format!("CONNECT {IPV6_UPSTREAM_TARGET} HTTP/1.1")
        );
    }
    assert!(receipts[1..].iter().all(|receipt| receipt.body.is_empty()));
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ipv6_upstream_daemon_relays_ipv4_destination_bytes_without_restart() -> anyhow::Result<()>
{
    use std::time::{Duration, Instant};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    anyhow::ensure!(
        unsafe { libc::geteuid() } != 0,
        "IPv6 upstream daemon seam requires non-root"
    );
    let mut harness = TestHarness::new().await?;
    harness.temp_dir.disable_cleanup(true);
    eprintln!(
        "IPv6 daemon fixtures: {}",
        harness.temp_dir.path().display()
    );
    let password = ipv6_upstream_password()?;
    let (address, endpoint) = ipv6_upstream_endpoint(
        harness.temp_dir.path().join("ipv6-daemon-receipts.json"),
        3,
        &password,
    )
    .await?;
    let config = ipv6_upstream_config(&harness, address.port(), &password)?;
    std::fs::write(&harness.config_path, toml::to_string(&config)?)?;
    let stdout = harness.temp_dir.path().join("ipv6-daemon.stdout.log");
    let stderr = harness.temp_dir.path().join("ipv6-daemon.stderr.log");
    let child = std::process::Command::new(env!("CARGO_BIN_EXE_rust_proxy"))
        .arg("daemon")
        .env("RUST_PROXY_CONFIG", &harness.config_path)
        .env("RUST_PROXY_STATE_DIR", &harness.state_dir)
        .env("RUST_PROXY_TEST_MODE", "1")
        .env("RUST_PROXY_TEST_ORIGINAL_DST", IPV6_UPSTREAM_TARGET)
        .env("RUST_LOG", "debug")
        .stdout(std::fs::File::create(&stdout)?)
        .stderr(std::fs::File::create(&stderr)?)
        .spawn()?;
    struct Ipv6OwnedDaemon(std::process::Child);
    impl Drop for Ipv6OwnedDaemon {
        fn drop(&mut self) {
            if self.0.try_wait().ok().flatten().is_none() {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
    }
    let mut daemon = Ipv6OwnedDaemon(child);
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        anyhow::ensure!(
            daemon.0.try_wait()?.is_none(),
            "IPv6 daemon exited before readiness"
        );
        let status = ipv6_upstream_cli(&harness, &["status", "--json"], &password)?;
        if status["daemon_running"] == true {
            assert_eq!(status["daemon"]["status"], "ready");
            assert_eq!(
                status["daemon"]["snapshot"]["identity"]["pid"],
                daemon.0.id()
            );
            assert_eq!(status["daemon"]["snapshot"]["test_mode"], true);
            assert_eq!(status["rules_active"], false);
            ipv6_upstream_assert_authority(
                &status["daemon"]["snapshot"]["applied"]["config"]["proxies"][0]["url"],
                address.port(),
            )?;
            break;
        }
        anyhow::ensure!(
            Instant::now() < deadline,
            "IPv6 daemon exceeded original 5s readiness bound"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let payloads: [&[u8]; 3] = [
        b"IPv6-upstream-relay-one",
        b"IPv6-upstream-relay-two",
        b"IPv6-upstream-relay-three",
    ];
    for payload in payloads {
        tokio::time::timeout(Duration::from_secs(2), async {
            let mut client =
                tokio::net::TcpStream::connect(("127.0.0.1", harness.listen_port())).await?;
            client.write_all(payload).await?;
            let mut echoed = vec![0; payload.len()];
            client.read_exact(&mut echoed).await?;
            assert_eq!(echoed, payload);
            client.shutdown().await?;
            let mut tail = Vec::new();
            client.read_to_end(&mut tail).await?;
            assert!(tail.is_empty());
            Ok::<(), anyhow::Error>(())
        })
        .await??;
    }
    let receipts = tokio::time::timeout(Duration::from_secs(5), endpoint).await???;
    assert_eq!(
        receipts.len(),
        3,
        "readiness and disabled health cannot inflate recipients"
    );
    for (receipt, payload) in receipts.iter().zip(payloads) {
        assert!(receipt.authorized);
        assert_eq!(
            receipt.request_line,
            format!("CONNECT {IPV6_UPSTREAM_TARGET} HTTP/1.1")
        );
        assert_eq!(receipt.body, payload);
    }
    let stopped = std::process::Command::new("kill")
        .args(["-TERM", &daemon.0.id().to_string()])
        .output()?;
    eprintln!(
        "IPv6 owned shutdown: {}\nstdout:{}\nstderr:{}",
        stopped.status,
        String::from_utf8_lossy(&stopped.stdout),
        String::from_utf8_lossy(&stopped.stderr)
    );
    assert!(stopped.status.success());
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(status) = daemon.0.try_wait()? {
            assert!(status.success());
            break;
        }
        anyhow::ensure!(
            Instant::now() < deadline,
            "IPv6 daemon graceful shutdown exceeded 5s"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    for path in [stdout, stderr] {
        let output = std::fs::read_to_string(path)?;
        for secret in [IPV6_UPSTREAM_USER, password.as_str()] {
            assert!(!output.contains(secret), "daemon emitted a credential");
        }
    }
    Ok(())
}

#[tokio::test]
async fn daemon_final_flush_preserves_real_cli_activation_and_exact_traffic() -> anyhow::Result<()>
{
    use std::time::{Duration, Instant};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    anyhow::ensure!(
        unsafe { libc::geteuid() } != 0,
        "persistence daemon seam requires non-root"
    );
    let harness = TestHarness::new().await?;
    let proxy = MockProxy::new(0, MockBehavior::TunnelEcho).await?;
    let mut config: toml::Value = toml::from_str(&std::fs::read_to_string(&harness.config_path)?)?;
    let mut proxies = Vec::new();
    for id in ["first", "second"] {
        let mut entry = toml::Table::new();
        entry.insert("id".into(), id.into());
        entry.insert("url".into(), proxy.url().into());
        proxies.push(toml::Value::Table(entry));
    }
    let root = config.as_table_mut().unwrap();
    root.insert("proxies".into(), proxies.into());
    root.insert("active_proxy".into(), "first".into());
    root.insert(
        "targets".into(),
        vec![toml::Value::String("persistence.target.invalid".into())].into(),
    );
    let settings = config["settings"].as_table_mut().unwrap();
    settings.insert("metrics_enabled".into(), false.into());
    settings.insert("health_check_enabled".into(), false.into());
    std::fs::write(&harness.config_path, toml::to_string(&config)?)?;
    assert!(harness.run_command(&["activate", "first"]).success);
    let work = tempfile::tempdir()?.keep();
    let log = work.join("daemon.stderr");
    let child = std::process::Command::new(env!("CARGO_BIN_EXE_rust_proxy"))
        .arg("daemon")
        .env("RUST_PROXY_CONFIG", &harness.config_path)
        .env("RUST_PROXY_STATE_DIR", &harness.state_dir)
        .env("RUST_PROXY_TEST_MODE", "1")
        .env(
            "RUST_PROXY_TEST_ORIGINAL_DST",
            "persistence.target.invalid:443",
        )
        .env("RUST_LOG", "info")
        .stdout(std::process::Stdio::null())
        .stderr(std::fs::File::create(&log)?)
        .spawn()?;
    struct OwnedDaemon(std::process::Child);
    impl Drop for OwnedDaemon {
        fn drop(&mut self) {
            if self.0.try_wait().ok().flatten().is_none() {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
    }
    let mut daemon = OwnedDaemon(child);
    let deadline = Instant::now() + Duration::from_secs(5);
    while !std::fs::read_to_string(&log)?.contains("transparent proxy listening") {
        anyhow::ensure!(
            daemon.0.try_wait()?.is_none(),
            "daemon exited before persistence proof"
        );
        anyhow::ensure!(
            Instant::now() < deadline,
            "persistence daemon startup exceeded budget"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let payload = b"persistence-counter-delta-payload";
    for _ in 0..3 {
        tokio::time::timeout(Duration::from_secs(2), async {
            let mut client =
                tokio::net::TcpStream::connect(("127.0.0.1", harness.listen_port())).await?;
            client.write_all(payload).await?;
            let mut echoed = vec![0; payload.len()];
            client.read_exact(&mut echoed).await?;
            anyhow::ensure!(echoed == payload, "persistence tunnel payload mismatch");
            Ok::<_, anyhow::Error>(())
        })
        .await??;
    }
    assert!(harness.run_command(&["activate", "second"]).success);
    let path = harness.state_dir.join("state.json");
    let before: serde_json::Value = serde_json::from_slice(&std::fs::read(&path)?)?;
    let activation = before["proxies"]["second"]["activated_at"].clone();
    assert!(activation.is_string());
    assert_eq!(
        before["proxies"]["first"]["bytes_sent"], 0,
        "traffic must still be dirty in the daemon cache"
    );
    // SAFETY: positive PID of the live child owned by this test, ordinary SIGTERM.
    anyhow::ensure!(
        unsafe { libc::kill(daemon.0.id() as libc::pid_t, libc::SIGTERM) } == 0,
        "cannot terminate persistence daemon"
    );
    let shutdown = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(status) = daemon.0.try_wait()? {
            assert!(status.success(), "daemon persistence exit failed");
            break;
        }
        anyhow::ensure!(
            Instant::now() < shutdown,
            "final persistence flush exceeded lifetime budget"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let after: serde_json::Value = serde_json::from_slice(&std::fs::read(&path)?)?;
    assert_eq!(after["proxies"]["second"]["activated_at"], activation);
    assert_eq!(after["proxies"]["first"]["bytes_sent"], 3 * payload.len());
    assert_eq!(
        after["proxies"]["first"]["bytes_received"],
        3 * payload.len()
    );
    assert_eq!(
        proxy.request_count(),
        3,
        "readiness cannot inflate the traffic denominator"
    );
    Ok(())
}

#[tokio::test]
async fn concurrent_config_mutations_wait_for_transaction_and_preserve_both_operations(
) -> anyhow::Result<()> {
    use std::os::fd::AsRawFd;
    use std::time::Duration;
    let harness = TestHarness::new().await?;
    let original = std::fs::read(&harness.config_path)?;
    let directory = std::fs::File::open(harness.config_path.parent().unwrap())?;
    // SAFETY: live directory descriptor; the controller owns this exclusive gate.
    anyhow::ensure!(
        unsafe { libc::flock(directory.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0,
        "cannot gate config transactions"
    );
    let launch = |args: &[&str]| {
        std::process::Command::new(env!("CARGO_BIN_EXE_rust_proxy"))
            .args(args)
            .env("RUST_PROXY_CONFIG", &harness.config_path)
            .env("RUST_PROXY_STATE_DIR", &harness.state_dir)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
    };
    let mut target = launch(&["targets", "add", "first.concurrent.invalid"])?;
    let mut proxy = launch(&[
        "proxy",
        "add",
        "second-concurrent",
        "http://127.0.0.1:12345",
    ])?;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let both_waiting = target.try_wait()?.is_none() && proxy.try_wait()?.is_none();
    let unchanged = std::fs::read(&harness.config_path)? == original;
    drop(directory);
    let target = target.wait_with_output()?;
    let proxy = proxy.wait_with_output()?;
    assert!(
        both_waiting && unchanged,
        "mutations bypassed the exclusive transaction gate"
    );
    assert!(
        target.status.success(),
        "target command: {}",
        String::from_utf8_lossy(&target.stderr)
    );
    assert!(
        proxy.status.success(),
        "proxy command: {}",
        String::from_utf8_lossy(&proxy.stderr)
    );
    let config: toml::Value = toml::from_str(&std::fs::read_to_string(&harness.config_path)?)?;
    assert!(config["targets"]
        .as_array()
        .unwrap()
        .iter()
        .any(|target| target.as_str() == Some("first.concurrent.invalid")));
    assert!(config["proxies"]
        .as_array()
        .unwrap()
        .iter()
        .any(|proxy| proxy["id"].as_str() == Some("second-concurrent")));
    Ok(())
}

#[tokio::test]
async fn busy_config_transaction_fails_without_changing_last_good_bytes() -> anyhow::Result<()> {
    use std::os::fd::AsRawFd;
    let harness = TestHarness::new().await?;
    let original = std::fs::read(&harness.config_path)?;
    let directory = std::fs::File::open(harness.config_path.parent().unwrap())?;
    // SAFETY: live test-owned directory descriptor, released by File drop.
    anyhow::ensure!(
        unsafe { libc::flock(directory.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0,
        "cannot hold busy transaction control"
    );
    // The controller NEVER releases the lock to produce success; the product
    // must emit its own bounded failure while the file remains unchanged.
    let started = std::time::Instant::now();
    let result = harness.run_command(&["targets", "add", "must-not-publish.invalid"]);
    drop(directory);
    assert!(!result.success);
    assert!(result
        .stderr
        .contains("Persistence transaction busy after two seconds"));
    assert!(started.elapsed() < std::time::Duration::from_secs(5));
    assert_eq!(std::fs::read(&harness.config_path)?, original);
    let recovered = harness.run_command(&["targets", "add", "must-not-publish.invalid"]);
    assert!(
        recovered.success,
        "lock remained stranded: {}",
        recovered.stderr
    );
    Ok(())
}

#[tokio::test]
async fn persisted_fifo_inputs_cannot_hang_cli_or_daemon_startup() -> anyhow::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::FileTypeExt;

    for filename in ["state.json", "runtime.json"] {
        let harness = TestHarness::new().await?;
        let config = cli_8bnf_config(&harness)?;
        std::fs::write(&harness.config_path, toml::to_string(&config)?)?;
        let fifo = harness.state_dir.join(filename);
        if fifo.exists() {
            std::fs::rename(&fifo, fifo.with_extension("previous"))?;
        }
        let name = std::ffi::CString::new(fifo.as_os_str().as_bytes())?;
        // SAFETY: a live terminated path in the test's isolated state directory.
        anyhow::ensure!(
            unsafe { libc::mkfifo(name.as_ptr(), 0o600) } == 0,
            "create persisted FIFO"
        );
        let notify_path = harness.state_dir.join("notify.sock");
        let notify = std::os::unix::net::UnixDatagram::bind(&notify_path)?;
        notify.set_nonblocking(true)?;
        let cases: &[&[&str]] = if filename == "state.json" {
            &[&["list", "--json"], &["status", "--json"], &["daemon"]]
        } else {
            &[&["status", "--json"], &["reload"], &["daemon"]]
        };
        for args in cases {
            let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_rust_proxy"));
            command
                .args(*args)
                .env("RUST_PROXY_CONFIG", &harness.config_path)
                .env("RUST_PROXY_STATE_DIR", &harness.state_dir)
                .env("RUST_PROXY_TEST_MODE", "1")
                .env("RUST_PROXY_OUTPUT_FORMAT", "json")
                .env_remove("NOTIFY_SOCKET")
                .kill_on_drop(true);
            if args[0] == "daemon" {
                command.env("NOTIFY_SOCKET", &notify_path);
            }
            let output = tokio::time::timeout(std::time::Duration::from_secs(3), command.output())
                .await
                .context("CLI waited for a persisted FIFO writer")??;
            eprintln!(
                "persisted FIFO {filename} {args:?}: {}\n{}\n{}",
                output.status,
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            if filename == "runtime.json" && args[0] == "status" {
                assert!(output.status.success());
                let report: serde_json::Value = serde_json::from_slice(&output.stdout)?;
                assert_eq!(report["daemon"]["status"], "unavailable");
                assert_eq!(report["daemon_running"], false);
            } else {
                assert!(!output.status.success());
                let error = String::from_utf8_lossy(&output.stderr);
                assert!(
                    error.contains(if filename == "state.json" || args[0] == "daemon" {
                        "regular file"
                    } else {
                        "unavailable"
                    })
                );
            }
            if args[0] == "daemon" {
                let mut message = [0; 128];
                assert_eq!(
                    notify.recv(&mut message).unwrap_err().kind(),
                    std::io::ErrorKind::WouldBlock,
                    "failed startup must not notify service readiness"
                );
            }
            assert!(std::fs::metadata(&fifo)?.file_type().is_fifo());
        }
        // Preserve the test-owned input, then prove commands recover without
        // leftover writer locks or invented corrupt-state quarantine files.
        std::fs::rename(&fifo, fifo.with_extension("fifo-preserved"))?;
        assert!(!std::fs::read_dir(&harness.state_dir)?.any(|entry| entry
            .is_ok_and(|entry| entry.file_name().to_string_lossy().contains(".corrupt-"))));
        let recovered = harness.run_command(&["list", "--json"]);
        assert!(
            recovered.success,
            "CLI failed to recover: {}",
            recovered.stderr
        );
    }
    Ok(())
}

async fn health_target_cli(
    harness: &TestHarness,
    args: &[&str],
) -> anyhow::Result<std::process::Output> {
    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_rust_proxy"));
    command
        .args(args)
        .env("RUST_PROXY_CONFIG", &harness.config_path)
        .env("RUST_PROXY_STATE_DIR", &harness.state_dir)
        .env("RUST_LOG", "")
        .env_remove("RUST_PROXY_OUTPUT_FORMAT")
        .env_remove("TOON_DEFAULT_FORMAT")
        .kill_on_drop(true);
    let output = tokio::time::timeout(std::time::Duration::from_secs(5), command.output())
        .await
        .context("health-target CLI exceeded its test deadline")??;
    eprintln!(
        "Health target {args:?}: {}\nstdout:\n{}\nstderr:\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    cli_8bnf_clean_output(&output);
    Ok(output)
}

#[tokio::test]
async fn https_proxy_cli_validates_peer_before_credentials_and_supports_health_get(
) -> anyhow::Result<()> {
    use base64::Engine as _;
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_rustls::rustls::{
        pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
        ServerConfig,
    };

    // Public test-only localhost certificate/key, valid through 2036-10-10.
    // Trust is scoped to each CLI child; the test runner's environment and
    // native trust store are never changed.
    const CERTIFICATE: &str = "MIIBUDCCAQKgAwIBAgIULmnM1+XLhtNukcbaA14gGFGiG5EwBQYDK2VwMBQxEjAQBgNVBAMMCWxvY2FsaG9zdDAeFw0yNjEwMTMyMzEzMDRaFw0zNjEwMTAyMzEzMDRaMBQxEjAQBgNVBAMMCWxvY2FsaG9zdDAqMAUGAytlcAMhALYa962bMj17JGFmOxgZH9kXD0ttqdAMMiVNIc6wo7TIo2YwZDAdBgNVHQ4EFgQUH2t/rhROpYaECVM8h2lBBM0uZocwHwYDVR0jBBgwFoAUH2t/rhROpYaECVM8h2lBBM0uZocwFAYDVR0RBA0wC4IJbG9jYWxob3N0MAwGA1UdEwEB/wQCMAAwBQYDK2VwA0EAauAETyQzW6rUFYIv7C9jIZzLq4F9DBsE7tjU2tNt/PLOhOs89yRvf4XuvEsoFng+j4M9kxz3DAzoFmoosk5aBQ==";
    let certificate =
        CertificateDer::from(base64::engine::general_purpose::STANDARD.decode(CERTIFICATE)?);
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        base64::engine::general_purpose::STANDARD
            .decode("MC4CAQAwBQYDK2VwBCIEIFiwy4LYMtUWxMvfd8cYBG+nlCvuEXsIyOq3MJSZGwLa")?,
    ));
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(
        ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![certificate], key)?,
    ));
    let harness = TestHarness::new().await?;
    let roots = harness.temp_dir.path().join("https-proxy-roots.pem");
    let invalid_roots = harness.temp_dir.path().join("invalid-roots.pem");
    let empty_roots = harness.temp_dir.path().join("https-proxy-roots");
    std::fs::create_dir(&empty_roots)?;
    // Valid PEM containing DER that cannot serve as a trust anchor.
    let invalid_pem = "-----BEGIN CERTIFICATE-----\nMAA=\n-----END CERTIFICATE-----\n";
    std::fs::write(&invalid_roots, invalid_pem)?;
    std::fs::write(
        &roots,
        format!(
            "{invalid_pem}-----BEGIN CERTIFICATE-----\n{CERTIFICATE}\n-----END CERTIFICATE-----\n"
        ),
    )?;
    let token = base64::engine::general_purpose::STANDARD.encode("tls-cli-user:tls-cli-secret");

    for (operation, host, trust_file) in [
        ("trace", "localhost", &roots),
        ("check", "localhost", &roots),
        // The same trusted certificate has no IP SAN. Changing only the URL
        // host must fail before CONNECT and its credentials reach the proxy.
        ("trace", "127.0.0.1", &roots),
        ("trace", "localhost", &invalid_roots),
    ] {
        let trusted_name = host == "localhost" && trust_file == &roots;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        let mut config = cli_8bnf_config(&harness)?;
        config["proxies"][0]["url"] =
            format!("https://tls-cli-user:tls-cli-secret@{host}:{port}").into();
        let settings = config["settings"].as_table_mut().unwrap();
        settings.insert("health_check_timeout_ms".into(), 2000.into());
        settings.insert(
            "health_check_target".into(),
            "GET http://127.0.0.1:18081/health?via=encrypted-proxy".into(),
        );
        std::fs::write(&harness.config_path, toml::to_string(&config)?)?;

        let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_rust_proxy"));
        if operation == "trace" {
            command.args(["trace", "http://127.0.0.1:18081/", "--json"]);
        } else {
            command.args(["check", "--test-connectivity", "--strict", "--json"]);
        }
        command
            .env("RUST_PROXY_CONFIG", &harness.config_path)
            .env("RUST_PROXY_STATE_DIR", &harness.state_dir)
            .env("SSL_CERT_FILE", trust_file)
            .env("SSL_CERT_DIR", &empty_roots)
            .env("RUST_LOG", "")
            .env_remove("RUST_PROXY_OUTPUT_FORMAT")
            .env_remove("TOON_DEFAULT_FORMAT")
            .kill_on_drop(true);

        let peer = tokio::time::timeout(Duration::from_secs(8), async {
            let (socket, _) = listener.accept().await?;
            let mut first_byte = [0];
            if trust_file == &invalid_roots {
                anyhow::ensure!(
                    socket.peek(&mut first_byte).await? == 0,
                    "the client sent data with no usable native trust anchors"
                );
                return Ok::<_, anyhow::Error>(None);
            }
            anyhow::ensure!(
                socket.peek(&mut first_byte).await? == 1,
                "missing ClientHello"
            );
            anyhow::ensure!(
                first_byte[0] == 22,
                "upstream received plaintext instead of a TLS handshake"
            );
            let handshake = acceptor.accept(socket).await;
            if !trusted_name {
                anyhow::ensure!(handshake.is_err(), "wrong proxy hostname was accepted");
                return Ok::<_, anyhow::Error>(None);
            }
            let mut stream = handshake.context("CLI did not authenticate the trusted proxy")?;
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                request.push(stream.read_u8().await?);
                anyhow::ensure!(request.len() <= 16 * 1024, "oversized proxy request");
            }
            let request = String::from_utf8(request)?;
            anyhow::ensure!(
                request.contains(&format!("Proxy-Authorization: Basic {token}\r\n")),
                "authenticated proxy request was missing after successful TLS"
            );
            if operation == "trace" {
                anyhow::ensure!(request.starts_with("CONNECT 127.0.0.1:18081 HTTP/1.1\r\n"));
                stream
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await?;
            } else {
                anyhow::ensure!(request.starts_with(
                    "GET http://127.0.0.1:18081/health?via=encrypted-proxy HTTP/1.1\r\n"
                ));
                stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nready")
                    .await?;
            }
            stream.flush().await?;
            Ok(Some(request))
        });
        // Both futures own their resources and have independent watchdogs.
        // No detached peer or child can survive a regression in either side.
        let process = tokio::time::timeout(Duration::from_secs(10), command.output());
        let (peer, process) = tokio::join!(peer, process);
        let receipt = peer.context("HTTPS proxy peer exceeded its independent watchdog")??;
        let output = process.context("HTTPS proxy CLI exceeded its independent watchdog")??;
        cli_8bnf_clean_output(&output);
        for bytes in [&output.stdout, &output.stderr] {
            let text = String::from_utf8_lossy(bytes);
            for secret in ["tls-cli-user", "tls-cli-secret", token.as_str()] {
                assert!(
                    !text.contains(secret),
                    "HTTPS proxy report exposed credentials"
                );
            }
        }
        let report: serde_json::Value = serde_json::from_slice(&output.stdout)?;
        assert_eq!(output.status.success(), trusted_name, "{report}");
        assert_eq!(receipt.is_some(), trusted_name);
        if operation == "trace" {
            assert_eq!(report["success"], trusted_name);
            assert!(report["proxy"]["url"]
                .as_str()
                .unwrap()
                .starts_with("https://"));
            let steps = report["steps"].as_array().unwrap();
            for phase in ["Proxy connect", "CONNECT request", "Proxy response"] {
                let step = steps.iter().find(|step| step["name"] == phase).unwrap();
                let expected = if trusted_name {
                    "ok"
                } else if phase == "Proxy connect" {
                    "failed"
                } else {
                    "skipped"
                };
                assert_eq!(step["status"], expected, "{report}");
            }
        } else {
            assert_eq!(report["connectivity"][0]["status"], "success", "{report}");
        }
    }
    Ok(())
}

#[tokio::test]
async fn health_target_validation_uses_authenticated_proxy_paths_and_overrides(
) -> anyhow::Result<()> {
    use base64::Engine as _;
    let harness = TestHarness::new().await?;
    // Reserve a local port without listening: it cannot accidentally become a
    // reachable direct endpoint while the proxy supplies its independent path.
    let unavailable = tokio::net::TcpSocket::new_v4()?;
    unavailable.bind("127.0.0.1:0".parse()?)?;
    let direct_target = unavailable.local_addr()?;
    assert!(tokio::net::TcpStream::connect(direct_target).await.is_err());
    let token = base64::engine::general_purpose::STANDARD.encode("health-user:health-secret");
    let connect = MockProxy::new(
        0,
        MockBehavior::AuthenticatedTunnelEcho {
            token: token.clone(),
        },
    )
    .await?;
    let get = MockProxy::new(0, MockBehavior::AuthenticatedTunnelEcho { token }).await?;
    let override_url = "http://proxy-only.invalid/health?check=private-health-token";
    let mut config = cli_8bnf_config(&harness)?;
    config["proxies"][0]["url"] =
        format!("http://health-user:health-secret@{}", connect.addr).into();
    let mut override_proxy = config["proxies"][0].clone();
    override_proxy["id"] = "override-proxy".into();
    override_proxy["url"] = format!("http://health-user:health-secret@{}", get.addr).into();
    override_proxy
        .as_table_mut()
        .unwrap()
        .insert("health_check_url".into(), override_url.into());
    config["proxies"]
        .as_array_mut()
        .unwrap()
        .push(override_proxy);
    let settings = config["settings"].as_table_mut().unwrap();
    settings.insert(
        "health_check_target".into(),
        format!("CONNECT {direct_target}").into(),
    );
    settings.insert("health_check_timeout_ms".into(), 500.into());
    std::fs::write(&harness.config_path, toml::to_string(&config)?)?;

    // Both flags must share one real request per proxy, including the override.
    let json = health_target_cli(
        &harness,
        &[
            "check",
            "--validate-health-target",
            "--test-connectivity",
            "--strict",
            "--json",
        ],
    )
    .await?;
    assert_eq!(json.status.code(), Some(0));
    let report: serde_json::Value = serde_json::from_slice(&json.stdout)?;
    assert_eq!(report["warnings"], serde_json::json!([]));
    assert_eq!(report["health_target"]["directly_reachable"], false);
    assert_eq!(report["health_target"]["reachable_through_proxy"], true);
    assert_eq!(report["health_target"]["tested_proxies"], 2);
    assert_eq!(report["health_target"]["successful_proxies"], 2);
    assert_eq!(report["health_target"]["results"], report["connectivity"]);
    assert_eq!(report["connectivity"][0]["proxy_id"], "test-proxy");
    assert_eq!(report["connectivity"][1]["proxy_id"], "override-proxy");
    assert_eq!(connect.request_count(), 1);
    assert_eq!(get.request_count(), 1);

    // Captured stdout is a pipe, so the existing implicit machine-output
    // contract must produce JSON even without an explicit --json flag.
    let piped =
        health_target_cli(&harness, &["check", "--validate-health-target", "--strict"]).await?;
    assert_eq!(piped.status.code(), Some(0));
    let piped_report: serde_json::Value = serde_json::from_slice(&piped.stdout)?;
    assert_eq!(piped_report["health_target"]["directly_reachable"], false);
    assert_eq!(
        piped_report["health_target"]["reachable_through_proxy"],
        true
    );
    assert_eq!(piped_report["health_target"]["tested_proxies"], 2);
    assert_eq!(piped_report["health_target"]["successful_proxies"], 2);
    let quiet = health_target_cli(
        &harness,
        &["check", "--validate-health-target", "--strict", "--quiet"],
    )
    .await?;
    assert_eq!(quiet.status.code(), Some(0));
    assert!(quiet.stdout.is_empty());
    assert!(quiet.stderr.is_empty());
    for output in [&json, &piped, &quiet] {
        for bytes in [&output.stdout, &output.stderr] {
            let text = String::from_utf8_lossy(bytes);
            for secret in ["health-user", "health-secret", "private-health-token"] {
                assert!(!text.contains(secret), "health validation exposed {secret}");
            }
        }
    }
    assert_eq!(connect.request_count(), 3);
    assert_eq!(get.request_count(), 3);
    for (proxy, line) in [
        (&connect, format!("CONNECT {direct_target} HTTP/1.1")),
        (&get, format!("GET {override_url} HTTP/1.1")),
    ] {
        for request in proxy.get_requests() {
            assert_eq!(request.request_line, line);
            assert!(request.headers.iter().any(|(name, value)| {
                name.eq_ignore_ascii_case("Proxy-Authorization") && value == "[redacted]"
            }));
        }
    }
    Ok(())
}

#[tokio::test]
async fn health_target_validation_reports_proxy_rejection_despite_open_direct_port(
) -> anyhow::Result<()> {
    use crate::common::mock_proxy::MockError;
    let harness = TestHarness::new().await?;
    let direct = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let proxy = MockProxy::new(
        0,
        MockBehavior::Failing {
            error: MockError::BadGateway,
        },
    )
    .await?;
    let mut config = cli_8bnf_config(&harness)?;
    config["proxies"][0]["url"] = proxy.url().into();
    let settings = config["settings"].as_table_mut().unwrap();
    settings.insert(
        "health_check_target".into(),
        format!("CONNECT {}", direct.local_addr()?).into(),
    );
    settings.insert("health_check_timeout_ms".into(), 200.into());
    std::fs::write(&harness.config_path, toml::to_string(&config)?)?;

    for (error, status, format) in [
        (MockError::BadGateway, "connect_failure", "json"),
        (MockError::AuthRequired, "auth_required", "toon"),
        (MockError::Timeout, "timeout", "json"),
    ] {
        proxy.set_behavior(MockBehavior::Failing { error });
        let output = health_target_cli(
            &harness,
            &[
                "check",
                "--validate-health-target",
                "--strict",
                "--format",
                format,
            ],
        )
        .await?;
        assert_eq!(output.status.code(), Some(2));
        let report = if format == "toon" {
            serde_json::Value::from(toon_rust::try_decode(
                std::str::from_utf8(&output.stdout)?,
                None,
            )?)
        } else {
            serde_json::from_slice(&output.stdout)?
        };
        assert_eq!(report["valid"], true);
        assert_eq!(report["health_target"]["directly_reachable"], true);
        assert_eq!(report["health_target"]["reachable_through_proxy"], false);
        // TOON decodes numeric values as f64; require the same exact counts
        // in both formats without depending on the decoder's integer storage.
        assert_eq!(
            report["health_target"]["tested_proxies"].as_f64(),
            Some(1.0)
        );
        assert_eq!(
            report["health_target"]["successful_proxies"].as_f64(),
            Some(0.0)
        );
        assert_eq!(report["health_target"]["results"][0]["status"], status);
        assert_eq!(report["summary"]["warning_count"].as_f64(), Some(1.0));
        assert_eq!(report["warnings"][0]["category"], "health_target");
        assert_eq!(report["warnings"][0]["id"], "test-proxy");
        assert!(report["connectivity"].is_null());
    }
    proxy.set_behavior(MockBehavior::Failing {
        error: MockError::BadGateway,
    });
    for strict in [false, true] {
        let mut args = vec!["check", "--validate-health-target", "--quiet"];
        if strict {
            args.push("--strict");
        }
        let output = health_target_cli(&harness, &args).await?;
        assert_eq!(output.status.code(), Some(if strict { 2 } else { 0 }));
        let text = String::from_utf8_lossy(&output.stdout);
        assert!(text.contains("health_target [test-proxy]"));
        assert!(text.contains("502"));
        assert!(!text.contains("directly reachable"));
    }
    assert_eq!(proxy.request_count(), 5);
    Ok(())
}

#[tokio::test]
async fn health_target_validation_does_not_certify_missing_or_invalid_proxy_configuration(
) -> anyhow::Result<()> {
    let harness = TestHarness::new().await?;
    let proxy = MockProxy::new(0, MockBehavior::Healthy { latency_ms: 0 }).await?;
    let mut config = cli_8bnf_config(&harness)?;
    config["proxies"][0]["url"] = proxy.url().into();
    config["settings"]["listen_port"] = 0.into();
    std::fs::write(&harness.config_path, toml::to_string(&config)?)?;
    let invalid =
        health_target_cli(&harness, &["check", "--validate-health-target", "--json"]).await?;
    assert_eq!(invalid.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&invalid.stdout)?;
    assert_eq!(report["health_target"]["tested_proxies"], 0);
    assert!(report["health_target"]["reachable_through_proxy"].is_null());
    assert_eq!(proxy.request_count(), 0);

    let unavailable = tokio::net::TcpSocket::new_v4()?;
    unavailable.bind("127.0.0.1:0".parse()?)?;
    config["settings"]["listen_port"] = i64::from(harness.listen_port()).into();
    config["settings"].as_table_mut().unwrap().insert(
        "health_check_target".into(),
        format!("CONNECT {}", unavailable.local_addr()?).into(),
    );
    config["proxies"] = Vec::<toml::Value>::new().into();
    config.as_table_mut().unwrap().remove("active_proxy");
    std::fs::write(&harness.config_path, toml::to_string(&config)?)?;
    let empty = health_target_cli(
        &harness,
        &["check", "--validate-health-target", "--strict", "--json"],
    )
    .await?;
    assert_eq!(empty.status.code(), Some(2));
    let report: serde_json::Value = serde_json::from_slice(&empty.stdout)?;
    assert_eq!(report["health_target"]["tested_proxies"], 0);
    assert!(report["health_target"]["reachable_through_proxy"].is_null());
    assert!(report["warnings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|warning| warning["category"] == "health_target"));
    Ok(())
}

/// Child-only trust environment: never affect concurrent feed-client tests.
/// The trust FIFO has no writer or fixture timeout. Only the product's probe
/// deadline and bounded runtime shutdown can produce the asserted result.
#[tokio::test]
async fn stalled_native_trust_read_cannot_block_health_deadline() -> anyhow::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    use std::time::{Duration, Instant};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let harness = TestHarness::new().await?;
    let work = tempfile::tempdir()?.keep();
    let fifo = work.join("stalled-trust.pem");
    let path = std::ffi::CString::new(fifo.as_os_str().as_bytes())?;
    // SAFETY: live NUL-terminated test-owned pathname and ordinary mode bits.
    anyhow::ensure!(
        unsafe { libc::mkfifo(path.as_ptr(), 0o600) } == 0,
        "failed creating private trust FIFO"
    );
    let empty_roots = work.join("empty-trust-dir");
    std::fs::create_dir(&empty_roots)?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}", listener.local_addr()?);
    assert!(
        harness
            .run_command(&["proxy", "add", "trust-probe", &url])
            .success
    );
    let mut config: toml::Value = toml::from_str(&std::fs::read_to_string(&harness.config_path)?)?;
    let settings = config["settings"].as_table_mut().unwrap();
    settings.insert(
        "health_check_target".into(),
        "GET https://localhost/health".into(),
    );
    settings.insert("health_check_timeout_ms".into(), 200.into());
    std::fs::write(&harness.config_path, toml::to_string(&config)?)?;
    let endpoint = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await?;
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            let mut byte = [0];
            stream.read_exact(&mut byte).await?;
            request.push(byte[0]);
            anyhow::ensure!(
                request.len() <= 16 * 1024,
                "trust probe request exceeded fixture cap"
            );
        }
        anyhow::ensure!(
            request.starts_with(b"CONNECT localhost:443 HTTP/1.1\r\n"),
            "trust fixture did not receive CONNECT"
        );
        stream
            .write_all(b"HTTP/1.1 200 Established\r\n\r\n")
            .await?;
        Ok::<_, anyhow::Error>(())
    });
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_rust_proxy"))
        .args(["check", "--json", "--test-connectivity"])
        .env("RUST_PROXY_CONFIG", &harness.config_path)
        .env("RUST_PROXY_STATE_DIR", &harness.state_dir)
        .env("SSL_CERT_FILE", &fifo)
        .env("SSL_CERT_DIR", &empty_roots)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()?;
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if start.elapsed() < Duration::from_secs(6) => {
                tokio::time::sleep(Duration::from_millis(25)).await
            }
            outcome => {
                let _ = child.kill();
                let output = child.wait_with_output()?;
                endpoint.abort();
                anyhow::bail!("trust probe exceeded product lifetime or failed polling: {outcome:?}; stderr: {}", String::from_utf8_lossy(&output.stderr));
            }
        }
    }
    let output = child.wait_with_output()?;
    assert!(output.status.success(), "trust probe CLI failed");
    let report: serde_json::Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(report["connectivity"][0]["status"], "timeout");
    assert_eq!(report["connectivity"][0]["error"], "Connection timeout");
    assert!(start.elapsed() < Duration::from_secs(6));
    tokio::time::timeout(Duration::from_secs(1), endpoint).await???;
    Ok(())
}

#[tokio::test]
async fn proxy_credentials_are_redacted_without_modifying_persisted_configuration(
) -> anyhow::Result<()> {
    let harness = TestHarness::new().await?;
    assert!(
        harness
            .run_command(&["proxy", "add", "secret-test", "http://127.0.0.1:12345"])
            .success
    );
    let mut config: toml::Value = toml::from_str(&std::fs::read_to_string(&harness.config_path)?)?;
    config["proxies"][0]["url"] =
        "http://distinct-url-user:distinct-url-password@127.0.0.1:12345".into();
    let mut auth = toml::Table::new();
    auth.insert("username".into(), "distinct-config-user".into());
    auth.insert("password".into(), "distinct-config-password".into());
    config["proxies"][0]["auth"] = auth.into();
    std::fs::write(&harness.config_path, toml::to_string(&config)?)?;
    let original = std::fs::read(&harness.config_path)?;
    for args in [
        vec!["proxy", "list"],
        vec!["list", "--json"],
        vec!["list", "--format", "toon"],
        vec!["list"],
        vec!["status", "--json"],
        vec!["check", "--json"],
        vec!["test", "example.invalid", "--json", "--verbose", "--no-dns"],
    ] {
        let result = harness.run_command(&args);
        assert!(result.success, "command failed: {args:?}");
        let output = format!("{}{}", result.stdout, result.stderr);
        for secret in [
            "distinct-url-user",
            "distinct-url-password",
            "distinct-config-user",
            "distinct-config-password",
        ] {
            assert!(
                !output.contains(secret),
                "command leaked a credential token: {args:?}"
            );
        }
    }
    assert_eq!(
        std::fs::read(&harness.config_path)?,
        original,
        "display redaction changed usable config"
    );
    // Even invalid URL/TOML errors must not echo the original credential line.
    config["proxies"][0]["url"] =
        "http://distinct-url-user:distinct-url-password@bad host:12345".into();
    std::fs::write(&harness.config_path, toml::to_string(&config)?)?;
    let invalid = harness.run_command(&["check", "--json"]);
    assert!(!invalid.success);
    assert!(!format!("{}{}", invalid.stdout, invalid.stderr).contains("distinct-url-password"));
    std::fs::write(&harness.config_path, "[[proxies]]\nid = \"broken\"\nurl = \"http://distinct-url-user:distinct-url-password@broken\n")?;
    let invalid = harness.run_command(&["list", "--json"]);
    assert!(!invalid.success);
    assert!(!format!("{}{}", invalid.stdout, invalid.stderr).contains("distinct-url-password"));
    Ok(())
}

#[tokio::test]
async fn proxy_update_preserves_selection_and_rotates_credential_sources_atomically(
) -> anyhow::Result<()> {
    let harness = TestHarness::new().await?;
    let run = |args: &[&str]| {
        std::process::Command::new(env!("CARGO_BIN_EXE_rust_proxy"))
            .arg("proxy")
            .args(args)
            .env("RUST_PROXY_CONFIG", &harness.config_path)
            .env("RUST_PROXY_STATE_DIR", &harness.state_dir)
            .env_remove("RUST_PROXY_OUTPUT_FORMAT")
            .env_remove("TOON_DEFAULT_FORMAT")
            .env_remove("RP_UPDATE_SERVICE_USERNAME")
            .env_remove("RP_UPDATE_SERVICE_PASSWORD")
            .output()
    };
    let added = run(&[
        "add",
        "editable",
        "http://update-url-user:update-url-secret@127.0.0.1:23456",
        "--priority",
        "7",
        "--weight",
        "4294967295",
        "--health-check-url",
        "https://health.invalid/ready?token=update-health-secret",
        "--json",
    ])?;
    assert!(added.status.success());
    let mut config: toml::Value = toml::from_str(&std::fs::read_to_string(&harness.config_path)?)?;
    assert_eq!(config["proxies"][0]["priority"].as_integer(), Some(7));
    assert_eq!(
        config["proxies"][0]["weight"].as_integer(),
        Some(4294967295)
    );
    let root = config
        .as_table_mut()
        .context("saved configuration must be a TOML table")?;
    root.insert("active_proxy".into(), "editable".into());
    root.insert(
        "activation_request".into(),
        "retain-operator-selection".into(),
    );
    std::fs::write(&harness.config_path, toml::to_string(&config)?)?;
    let previous = config.clone();

    let changed = run(&[
        "update",
        "editable",
        "--url",
        "https://[::1]:23457",
        "--username-env",
        "RP_UPDATE_SERVICE_USERNAME",
        "--password-env",
        "RP_UPDATE_SERVICE_PASSWORD",
        "--priority",
        "0",
        "--weight",
        "0",
        "--json",
    ])?;
    assert!(changed.status.success());
    let reply: serde_json::Value = serde_json::from_slice(&changed.stdout)?;
    assert_eq!(reply["updated"], true);
    assert_eq!(reply["active_proxy"], "editable");
    assert_eq!(reply["routing_enabled"], true);
    config = toml::from_str(&std::fs::read_to_string(&harness.config_path)?)?;
    for field in ["active_proxy", "activation_request", "settings", "targets"] {
        assert_eq!(config[field], previous[field], "update changed {field}");
    }
    let proxy = &config["proxies"][0];
    assert_eq!(proxy["url"].as_str(), Some("https://[::1]:23457"));
    assert_eq!(proxy["weight"].as_integer(), Some(0));
    assert_eq!(proxy["priority"].as_integer(), Some(0));
    assert_eq!(
        proxy["health_check_url"],
        previous["proxies"][0]["health_check_url"]
    );
    assert_eq!(
        proxy["auth"]["username_env"].as_str(),
        Some("RP_UPDATE_SERVICE_USERNAME")
    );
    assert_eq!(
        proxy["auth"]["password_env"].as_str(),
        Some("RP_UPDATE_SERVICE_PASSWORD")
    );
    assert!(proxy["auth"].get("username").is_none());
    assert!(proxy["auth"].get("password").is_none());

    let unchanged_bytes = std::fs::read(&harness.config_path)?;
    let unchanged = run(&["update", "editable", "--weight", "0", "--format", "toon"])?;
    assert!(unchanged.status.success());
    let reply: serde_json::Value =
        toon_rust::try_decode(std::str::from_utf8(&unchanged.stdout)?, None)?.into();
    assert_eq!(reply["updated"], false);
    assert_eq!(std::fs::read(&harness.config_path)?, unchanged_bytes);

    let rotated = run(&[
        "update",
        "editable",
        "--username",
        "update-stored-user",
        "--password",
        "update-stored-secret",
        "--json",
    ])?;
    assert!(rotated.status.success());
    config = toml::from_str(&std::fs::read_to_string(&harness.config_path)?)?;
    let auth = &config["proxies"][0]["auth"];
    assert_eq!(auth["password"].as_str(), Some("update-stored-secret"));
    assert!(auth.get("username_env").is_none());
    assert!(auth.get("password_env").is_none());

    let cleared = run(&[
        "update",
        "editable",
        "--url",
        "https://update-url-user:update-url-secret@[::1]:23458",
        "--clear-auth",
        "--clear-priority",
        "--clear-health-check-url",
        "--json",
    ])?;
    assert!(cleared.status.success());
    config = toml::from_str(&std::fs::read_to_string(&harness.config_path)?)?;
    let proxy = &config["proxies"][0];
    assert_eq!(proxy["url"].as_str(), Some("https://[::1]:23458"));
    assert!(proxy["auth"].as_table().unwrap().is_empty());
    assert!(proxy.get("priority").is_none());
    assert!(proxy.get("health_check_url").is_none());
    for output in [&added, &changed, &unchanged, &rotated, &cleared] {
        cli_8bnf_clean_output(output);
        let rendered = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        for secret in [
            "update-url-user",
            "update-url-secret",
            "update-stored-user",
            "update-stored-secret",
            "update-health-secret",
        ] {
            assert!(
                !rendered.contains(secret),
                "proxy edit exposed a credential or health URL"
            );
        }
    }
    Ok(())
}

#[tokio::test]
async fn proxy_update_rejects_invalid_edits_without_publishing_partial_changes(
) -> anyhow::Result<()> {
    let harness = TestHarness::new().await?;
    let run = |args: &[&str]| {
        std::process::Command::new(env!("CARGO_BIN_EXE_rust_proxy"))
            .arg("proxy")
            .args(args)
            .env("RUST_PROXY_CONFIG", &harness.config_path)
            .env("RUST_PROXY_STATE_DIR", &harness.state_dir)
            .output()
    };
    assert!(run(&["add", "editable", "http://127.0.0.1:23456"])?
        .status
        .success());
    let original = std::fs::read(&harness.config_path)?;
    for args in [
        vec!["update", "editable"],
        vec!["update", "missing", "--weight", "5"],
        vec![
            "update",
            "editable",
            "--url",
            "localhost:0",
            "--priority",
            "5",
        ],
        vec![
            "update",
            "editable",
            "--url",
            "socks5://update-invalid-secret@localhost",
        ],
        vec!["update", "editable", "--password", "update-invalid-secret"],
        vec![
            "update",
            "editable",
            "--username",
            "user",
            "--password-env",
            "BAD=NAME",
        ],
        vec![
            "update",
            "editable",
            "--health-check-url",
            "https://update-invalid-secret@host/path",
        ],
        vec![
            "update",
            "editable",
            "--health-check-url",
            "file:///tmp/update-invalid-secret",
        ],
        vec![
            "update",
            "editable",
            "--clear-auth",
            "--password",
            "update-invalid-secret",
        ],
        vec!["update", "editable", "--priority", "2", "--clear-priority"],
        vec![
            "update",
            "editable",
            "--health-check-url",
            "https://host/",
            "--clear-health-check-url",
        ],
        vec!["update", "editable", "--weight", "4294967296"],
        vec![
            "add",
            "bad",
            "http://localhost:23457",
            "--health-check-url",
            "file:///tmp/secret",
        ],
    ] {
        let result = run(&args)?;
        assert!(!result.status.success(), "invalid proxy edit succeeded");
        assert_eq!(
            std::fs::read(&harness.config_path)?,
            original,
            "rejected edit changed configuration"
        );
        let rendered = format!(
            "{}{}",
            String::from_utf8_lossy(&result.stdout),
            String::from_utf8_lossy(&result.stderr)
        );
        assert!(
            !rendered.contains("update-invalid-secret"),
            "rejected edit exposed credentials"
        );
    }
    Ok(())
}

#[tokio::test]
async fn proxy_inventory_machine_outputs_and_atomic_endpoint_admission() -> anyhow::Result<()> {
    let harness = TestHarness::new().await?;
    // Keep credential-bearing arguments out of the test harness's command log.
    let run = |args: &[&str]| {
        std::process::Command::new(env!("CARGO_BIN_EXE_rust_proxy"))
            .arg("proxy")
            .args(args)
            .env("RUST_PROXY_CONFIG", &harness.config_path)
            .env("RUST_PROXY_STATE_DIR", &harness.state_dir)
            .env_remove("RUST_PROXY_OUTPUT_FORMAT")
            .env_remove("TOON_DEFAULT_FORMAT")
            .env_remove("RP_TEST_SERVICE_ONLY_PASSWORD")
            .output()
    };
    let original = std::fs::read(&harness.config_path)?;
    for args in [
        vec!["add", "bad", "socks5://probe-user:probe-secret@localhost"],
        vec!["add", "bad", "localhost:0"],
        vec!["add", "bad", "localhost:80", "--password", "probe-secret"],
        vec!["add", "bad", "http://probe%3Auser:probe-secret@localhost"],
        vec![
            "add",
            "bad",
            "localhost:80",
            "--username",
            "probe-user",
            "--password-env",
            "BAD=NAME",
        ],
    ] {
        let result = run(&args)?;
        cli_8bnf_failure(&result, "json", "proxy add")?;
        for secret in ["probe-user", "probe-secret"] {
            assert!(!String::from_utf8_lossy(&result.stdout).contains(secret));
            assert!(!String::from_utf8_lossy(&result.stderr).contains(secret));
        }
        assert_eq!(std::fs::read(&harness.config_path)?, original);
    }

    let added = run(&[
        "add",
        "one",
        "http://probe-user@127.0.0.1:8080",
        "--password-env",
        "RP_TEST_SERVICE_ONLY_PASSWORD",
    ])?;
    assert!(added.status.success());
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&added.stdout)?,
        serde_json::json!({"ok":true, "added":true, "id":"one"})
    );
    for args in [
        vec!["list"],
        vec!["list", "--json"],
        vec!["list", "--format", "toon"],
    ] {
        let listed = run(&args)?;
        assert!(listed.status.success());
        let rows: serde_json::Value = if args.contains(&"toon") {
            toon_rust::try_decode(std::str::from_utf8(&listed.stdout)?, None)?.into()
        } else {
            serde_json::from_slice(&listed.stdout)?
        };
        assert_eq!(
            rows,
            serde_json::json!([{"id":"one","url":"http://127.0.0.1:8080"}])
        );
    }
    let removed = run(&["remove", "one", "--json"])?;
    assert!(removed.status.success());
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&removed.stdout)?,
        serde_json::json!({"ok":true, "removed":true, "id":"one","active_proxy":null,"routing_enabled":false})
    );
    let empty = run(&["list"])?;
    assert!(empty.status.success());
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&empty.stdout)?,
        serde_json::json!([])
    );

    let added = run(&[
        "add",
        "secure",
        "https://probe-user:probe-secret@localhost:8443",
    ])?;
    assert!(added.status.success());
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&added.stdout)?,
        serde_json::json!({"ok":true, "added":true, "id":"secure"})
    );
    for args in [vec!["list", "--json"], vec!["list", "--format", "toon"]] {
        let listed = run(&args)?;
        assert!(listed.status.success());
        for bytes in [&listed.stdout, &listed.stderr] {
            let text = String::from_utf8_lossy(bytes);
            for secret in ["probe-user", "probe-secret"] {
                assert!(
                    !text.contains(secret),
                    "HTTPS inventory exposed credentials"
                );
            }
        }
        let rows: serde_json::Value = if args.contains(&"toon") {
            toon_rust::try_decode(std::str::from_utf8(&listed.stdout)?, None)?.into()
        } else {
            serde_json::from_slice(&listed.stdout)?
        };
        assert_eq!(
            rows,
            serde_json::json!([{"id":"secure","url":"https://localhost:8443"}])
        );
    }
    let removed = run(&["remove", "secure", "--json"])?;
    assert!(removed.status.success());
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&removed.stdout)?,
        serde_json::json!({"ok":true, "removed":true, "id":"secure","active_proxy":null,"routing_enabled":false})
    );
    let empty = run(&["list"])?;
    assert!(empty.status.success());
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&empty.stdout)?,
        serde_json::json!([])
    );
    Ok(())
}

#[tokio::test]
async fn unsupported_proxy_transport_and_incomplete_auth_fail_before_listener_admission(
) -> anyhow::Result<()> {
    for (url, username) in [
        ("socks5://127.0.0.1:12345", None),
        ("http://127.0.0.1:12345", Some("partial-auth-user")),
    ] {
        let harness = TestHarness::new().await?;
        assert!(
            harness
                .run_command(&["proxy", "add", "rejected", "http://127.0.0.1:12345"])
                .success
        );
        assert!(harness.run_command(&["activate", "rejected"]).success);
        let mut config: toml::Value =
            toml::from_str(&std::fs::read_to_string(&harness.config_path)?)?;
        config["proxies"][0]["url"] = url.into();
        if let Some(username) = username {
            let mut auth = toml::Table::new();
            auth.insert("username".into(), username.into());
            config["proxies"][0]["auth"] = auth.into();
        }
        std::fs::write(&harness.config_path, toml::to_string(&config)?)?;
        let before = std::fs::read(&harness.config_path)?;
        let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_rust_proxy"));
        command
            .arg("daemon")
            .env("RUST_PROXY_CONFIG", &harness.config_path)
            .env("RUST_PROXY_STATE_DIR", &harness.state_dir)
            .env("RUST_PROXY_TEST_MODE", "1")
            .kill_on_drop(true);
        let result = tokio::time::timeout(std::time::Duration::from_secs(5), command.output())
            .await
            .context("invalid daemon endpoint exceeded its independent process watchdog")??;
        assert!(!result.status.success());
        assert!(
            std::net::TcpStream::connect(("127.0.0.1", harness.listen_port())).is_err(),
            "rejected endpoint opened a listener"
        );
        assert_eq!(std::fs::read(&harness.config_path)?, before);
        let output = String::from_utf8(result.stderr)?;
        assert!(!output.contains("partial-auth-user"));
    }
    Ok(())
}

/// Test that the test harness can be created
#[tokio::test]
async fn test_harness_creation() {
    let harness = TestHarness::new().await;
    assert!(harness.is_ok(), "Failed to create test harness");
    let harness = harness.unwrap();
    assert!(harness.config_path.exists());
    assert!(harness.state_dir.exists());
    harness.cleanup().await;
}

/// Test that we can create a mock proxy server
#[tokio::test]
async fn test_mock_proxy_creation() {
    let mock = MockProxy::new(0, MockBehavior::Healthy { latency_ms: 0 }).await;
    assert!(mock.is_ok(), "Failed to create mock proxy");
    let mock = mock.unwrap();
    assert!(mock.port > 0);
    assert!(!mock.url().is_empty());
}

/// Test that config fixtures generate valid TOML
#[test]
fn test_fixtures_are_valid_toml() {
    let configs = [
        fixtures::minimal_config(12345),
        fixtures::single_proxy_config(12345, "http://localhost:8080"),
        fixtures::multi_proxy_config(12345, &["http://localhost:8080", "http://localhost:8081"]),
        fixtures::config_with_health_check(12345, "http://localhost:8080", 5, 3),
        fixtures::config_with_failover(12345, "http://localhost:8080", "http://localhost:8081", 30),
    ];

    for (i, config) in configs.iter().enumerate() {
        let result: Result<toml::Value, _> = toml::from_str(config);
        assert!(
            result.is_ok(),
            "Fixture {} failed to parse as TOML: {:?}",
            i,
            result.err()
        );
    }
}

/// Test the assertion helpers
#[test]
fn test_assertion_json_path() {
    let json: serde_json::Value = serde_json::json!({
        "name": "test",
        "nested": {
            "value": 42,
            "array": [1, 2, 3]
        }
    });

    assert_json_field_exists(&json, "name", "name should exist");
    assert_json_field_exists(&json, "nested.value", "nested.value should exist");
    assert_json_field_is_string(&json, "name", "name should be string");
    assert_json_field_is_array(&json, "nested.array", "nested.array should be array");
    assert_json_array_len(&json, "nested.array", 3, "array should have 3 elements");
}

/// Test TOON output round-trip for list output
#[tokio::test]
async fn test_list_toon_roundtrip() {
    let harness = TestHarness::new().await.expect("Failed to create harness");

    let json_result = harness.run_command(&["list", "--format", "json"]);
    assert!(
        json_result.success,
        "list --format json failed: {}",
        json_result.stderr
    );

    let toon_result = harness.run_command(&["list", "--format", "toon"]);
    assert!(
        toon_result.success,
        "list --format toon failed: {}",
        toon_result.stderr
    );

    let decoded =
        toon_rust::try_decode(&toon_result.stdout, None).expect("Failed to decode TOON output");
    let expected: serde_json::Value =
        serde_json::from_str(&json_result.stdout).expect("Failed to parse JSON output");
    assert_eq!(decoded, expected.into());

    harness.cleanup().await;
}

/// Different requested state directories must isolate actual CLI writes even
/// when both processes inherit the same HOME and XDG defaults.
#[tokio::test]
async fn explicit_state_directories_isolate_cli_activation_and_statistics() -> anyhow::Result<()> {
    let first = TestHarness::new().await?;
    let second = TestHarness::new().await?;
    for (harness, id) in [(&first, "isolated-first"), (&second, "isolated-second")] {
        for args in [
            vec!["proxy", "add", id, "http://127.0.0.1:12345"],
            vec!["activate", id],
        ] {
            let result = harness.run_command(&args);
            assert!(result.success, "{args:?}: {}", result.stderr);
        }
        assert!(harness.state_dir.join("state.json").is_file());
    }
    let first_stats = first.run_command(&["list", "--json"]).json()?["stats"].clone();
    let second_stats = second.run_command(&["list", "--json"]).json()?["stats"].clone();
    assert_eq!(first_stats["proxies"].as_object().unwrap().len(), 1);
    assert_eq!(second_stats["proxies"].as_object().unwrap().len(), 1);
    assert!(first_stats["proxies"]["isolated-first"]["activated_at"].is_string());
    assert!(first_stats["proxies"]["isolated-second"].is_null());
    assert!(second_stats["proxies"]["isolated-second"]["activated_at"].is_string());
    assert!(second_stats["proxies"]["isolated-first"].is_null());
    Ok(())
}

/// Real CLI mutations and diagnostics; the no-DNS path establishes config
/// identity only. Kernel interception is qualified separately.
#[tokio::test]
async fn custom_domain_onboarding_has_truthful_provider_and_canonical_identity(
) -> anyhow::Result<()> {
    let harness = TestHarness::new().await?;
    for args in [
        vec!["init"],
        vec!["proxy", "add", "customer-proxy", "http://127.0.0.1:12345"],
        vec!["targets", "add", "Customer.Example.Invalid."],
        vec!["activate", "customer-proxy"],
        vec![
            "targets",
            "add",
            "hinted.example.invalid",
            "--provider",
            "cloudflare",
        ],
        vec!["targets", "add", "API.OpenAI.com."],
    ] {
        let result = harness.run_command(&args);
        assert!(result.success, "{args:?}: {}", result.stderr);
    }
    let check = harness.run_command(&["check", "--json"]);
    assert!(check.success, "{} {}", check.stdout, check.stderr);
    check.json()?;

    let listed = harness.run_command(&["targets", "list", "--json"]);
    assert!(listed.success, "{}", listed.stderr);
    let targets = listed.json()?;
    assert_eq!(targets[0]["domain"], "customer.example.invalid");
    assert!(targets[0]["provider"].is_null());
    assert_eq!(targets[1]["provider"], "cloudflare");
    assert_eq!(targets[2]["provider"], "openai");

    let test = harness.run_command(&[
        "test",
        "Customer.Example.Invalid.",
        "--json",
        "--verbose",
        "--no-dns",
    ]);
    assert!(test.success, "{}", test.stderr);
    let decision = test.json()?;
    assert_eq!(decision["domain"], "customer.example.invalid");
    assert_eq!(decision["would_proxy"], true);
    assert!(decision["routing_decision"]["target_provider"].is_null());
    assert_eq!(decision["active_proxy"]["id"], "customer-proxy");

    let toon = harness.run_command(&["targets", "list", "--format", "toon"]);
    assert!(toon.success, "{}", toon.stderr);
    assert_eq!(toon_rust::try_decode(&toon.stdout, None)?, targets.into());

    let before = std::fs::read(&harness.config_path)?;
    for domain in [
        "CUSTOMER.EXAMPLE.INVALID",
        "https://bad.invalid",
        "bad.invalid:443",
        "bad..invalid",
        "*.bad.invalid",
        "bad.invalid/path",
    ] {
        let result = harness.run_command(&["targets", "add", domain]);
        assert!(!result.success, "accepted {domain}");
        assert_eq!(
            std::fs::read(&harness.config_path)?,
            before,
            "failed mutation changed config"
        );
    }
    let removed = harness.run_command(&["targets", "remove", "CUSTOMER.EXAMPLE.INVALID."]);
    assert!(removed.success, "{}", removed.stderr);
    let direct = harness.run_command(&["test", "customer.example.invalid", "--json", "--no-dns"]);
    assert_eq!(direct.json()?["would_proxy"], false);
    Ok(())
}

/// Fault-injected executables prove CLI error classification and config
/// preservation. They do not establish kernel rule removal.
#[tokio::test]
async fn deactivate_reports_permission_failure_and_accepts_confirmed_absence() -> anyhow::Result<()>
{
    use std::os::unix::fs::PermissionsExt;
    let harness = TestHarness::new().await?;
    let added = harness.run_command(&["proxy", "add", "upstream", "http://127.0.0.1:12345"]);
    assert!(added.success, "{}", added.stderr);
    let activated = harness.run_command(&["activate", "upstream"]);
    assert!(activated.success, "{}", activated.stderr);
    let before = std::fs::read(&harness.config_path)?;
    let bin_dir = harness.temp_dir.path().join("fault-tools");
    std::fs::create_dir(&bin_dir)?;
    // Acquiring a writer lock would create this directory even without a
    // config save. Keep-rules previews also need no firewall executables.
    let missing_dir = harness.temp_dir.path().join("uninitialized");
    let missing = std::process::Command::new(env!("CARGO_BIN_EXE_rust_proxy"))
        .args(["deactivate", "--dry-run", "--keep-rules", "--json"])
        .env("RUST_PROXY_CONFIG", missing_dir.join("config.toml"))
        .env("RUST_PROXY_STATE_DIR", missing_dir.join("state"))
        .env("PATH", &bin_dir)
        .output()?;
    assert!(missing.status.success());
    assert!(!missing_dir.exists());

    let run = |args: &[&str]| {
        std::process::Command::new(env!("CARGO_BIN_EXE_rust_proxy"))
            .arg("deactivate")
            .args(args)
            .env("RUST_PROXY_CONFIG", &harness.config_path)
            .env("RUST_PROXY_STATE_DIR", &harness.state_dir)
            .env("PATH", &bin_dir)
            .output()
    };
    for (name, message, code) in [
        (
            "iptables",
            "Could not fetch rule set generation id: Permission denied",
            4,
        ),
        ("ipset", "Permission denied", 1),
    ] {
        let path = bin_dir.join(name);
        std::fs::write(
            &path,
            format!("#!/bin/sh\nprintf '%s\\n' '{message}' >&2\nexit {code}\n"),
        )?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    }
    let kept = run(&["--dry-run", "--keep-rules", "--format", "toon"])?;
    assert!(kept.status.success());
    let kept: serde_json::Value =
        toon_rust::try_decode(std::str::from_utf8(&kept.stdout)?, None)?.into();
    assert_eq!(kept["dry_run"], true);
    assert!(kept["firewall"].is_null());
    assert_eq!(kept["before"]["active_proxy"], "upstream");
    assert_eq!(kept["after"]["active_proxy"], "upstream");
    assert_eq!(kept["after"]["routing_enabled"], true);
    assert_eq!(kept["would_save_config"], false);
    let keep = run(&["--keep-rules"])?;
    assert!(
        keep.status.success(),
        "{}",
        String::from_utf8_lossy(&keep.stderr)
    );
    let kept: serde_json::Value = serde_json::from_slice(&keep.stdout)?;
    assert_eq!(kept["result"], "kept");
    assert_eq!(kept["saved"], false);
    assert_eq!(kept["firewall"]["inspected"], false);
    assert_eq!(kept["after"]["active_proxy"], "upstream");
    assert_eq!(std::fs::read(&harness.config_path)?, before);

    // Preview may read firewall state. A denied probe cannot be presented as
    // confirmed absence or mutate the selected configuration.
    let refused = run(&["--dry-run", "--json"])?;
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("Permission denied"));
    assert_eq!(std::fs::read(&harness.config_path)?, before);
    let denied = run(&[])?;
    assert!(!denied.status.success());
    assert!(String::from_utf8_lossy(&denied.stderr).contains("Permission denied"));
    assert!(!String::from_utf8_lossy(&denied.stdout).contains("deactivated"));
    assert_eq!(std::fs::read(&harness.config_path)?, before);
    for (name, message) in [
        ("iptables", "No chain/target/match by that name."),
        ("ipset", "The set with the given name does not exist"),
    ] {
        std::fs::write(
            bin_dir.join(name),
            format!("#!/bin/sh\nprintf '%s\\n' '{message}' >&2\nexit 1\n"),
        )?;
    }
    let preview = run(&["-n", "--json"])?;
    assert!(preview.status.success());
    let preview: serde_json::Value = serde_json::from_slice(&preview.stdout)?;
    assert_eq!(preview["would_save_config"], true);
    assert_eq!(preview["firewall"]["name_source"], "configuration");
    assert_eq!(preview["firewall"]["chain_present"], false);
    assert_eq!(preview["after"]["routing_enabled"], false);
    assert_eq!(std::fs::read(&harness.config_path)?, before);
    let absent = run(&[])?;
    assert!(
        absent.status.success(),
        "{}",
        String::from_utf8_lossy(&absent.stderr)
    );
    let absent: serde_json::Value = serde_json::from_slice(&absent.stdout)?;
    assert_eq!(absent["result"], "deactivated");
    assert_eq!(absent["saved"], true);
    assert_eq!(absent["after"]["routing_enabled"], false);
    assert!(absent["after"]["active_proxy"].is_null());
    assert_eq!(absent["firewall"]["action"], "confirmed_absent");
    let config: toml::Value = toml::from_str(&std::fs::read_to_string(&harness.config_path)?)?;
    assert!(config.get("active_proxy").is_none());
    assert_eq!(config["settings"]["routing_enabled"].as_bool(), Some(false));
    assert!(harness.run_command(&["activate", "upstream"]).success);
    let reactivated: toml::Value = toml::from_str(&std::fs::read_to_string(&harness.config_path)?)?;
    assert_eq!(
        reactivated["settings"]["routing_enabled"].as_bool(),
        Some(true)
    );
    Ok(())
}

#[tokio::test]
async fn provider_ranges_init_is_opt_in_and_existing_choices_are_preserved() -> anyhow::Result<()> {
    let harness = TestHarness::new().await?;
    let path = harness.temp_dir.path().join("new-config.toml");
    let environment = [("RUST_PROXY_CONFIG", path.to_str().unwrap())];
    let initialized = cli_8bnf_run(&harness, &["init"], &environment)?;
    assert_eq!(initialized.status.code(), Some(0));
    let mut config: toml::Value = toml::from_str(&std::fs::read_to_string(&path)?)?;
    for key in [
        "include_aws_ip_ranges",
        "include_cloudflare_ip_ranges",
        "include_google_ip_ranges",
    ] {
        assert_eq!(config["settings"][key].as_bool(), Some(false));
    }

    // Saved choices from an older installation survive init and read-only view.
    config["settings"]["include_aws_ip_ranges"] = true.into();
    config["settings"]["include_google_ip_ranges"] = true.into();
    std::fs::write(&path, toml::to_string(&config)?)?;
    let original = std::fs::read(&path)?;
    let initialized = cli_8bnf_run(&harness, &["init"], &environment)?;
    assert_eq!(initialized.status.code(), Some(0));
    assert_eq!(std::fs::read(&path)?, original);
    let viewed = cli_8bnf_run(&harness, &["targets", "ranges", "--json"], &environment)?;
    assert_eq!(viewed.status.code(), Some(0));
    let report: serde_json::Value = serde_json::from_slice(&viewed.stdout)?;
    assert_eq!(
        report["enabled_providers"],
        serde_json::json!(["aws", "google"])
    );
    assert_eq!(report["changed"], false);
    assert_eq!(report["state"], "configured");
    assert_eq!(std::fs::read(&path)?, original);
    Ok(())
}

#[tokio::test]
async fn provider_ranges_cli_changes_multiple_feeds_and_preserves_read_only_bytes(
) -> anyhow::Result<()> {
    let harness = TestHarness::new().await?;
    let mut config = cli_8bnf_config(&harness)?;
    let proxy = config["proxies"][0].as_table_mut().unwrap();
    proxy.insert("priority".into(), 7.into());
    proxy.insert("weight".into(), 37.into());
    proxy.insert(
        "health_check_url".into(),
        "http://checks.invalid/preserved".into(),
    );
    config["settings"]["include_google_ip_ranges"] = true.into();
    std::fs::write(&harness.config_path, toml::to_string(&config)?)?;
    let original = std::fs::read(&harness.config_path)?;
    let modified = std::fs::metadata(&harness.config_path)?.modified()?;
    let view = cli_8bnf_run(&harness, &["targets", "ranges", "--json"], &[])?;
    assert_eq!(view.status.code(), Some(0));
    let report: serde_json::Value = serde_json::from_slice(&view.stdout)?;
    assert_eq!(report["enabled_providers"], serde_json::json!(["google"]));
    assert_eq!(report["routing_scope"], "destination_ipv4_tcp");
    assert_eq!(report["exact_hostname_isolation"], false);
    assert!(report["scope_note"]
        .as_str()
        .unwrap()
        .contains("sharing matched addresses"));
    assert_eq!(std::fs::read(&harness.config_path)?, original);
    assert_eq!(
        std::fs::metadata(&harness.config_path)?.modified()?,
        modified
    );

    let changed = cli_8bnf_run(
        &harness,
        &[
            "targets",
            "ranges",
            "--enable",
            "aws,cloudflare",
            "--disable",
            "google",
            "--json",
        ],
        &[],
    )?;
    assert_eq!(changed.status.code(), Some(0));
    let report: serde_json::Value = serde_json::from_slice(&changed.stdout)?;
    assert_eq!(report["changed"], true);
    assert_eq!(
        report["enabled_providers"],
        serde_json::json!(["aws", "cloudflare"])
    );
    assert_eq!(
        report["providers"],
        serde_json::json!({"aws": true, "cloudflare": true, "google": false})
    );
    let saved: toml::Value = toml::from_str(&std::fs::read_to_string(&harness.config_path)?)?;
    assert_eq!(
        saved["settings"]["include_aws_ip_ranges"].as_bool(),
        Some(true)
    );
    assert_eq!(
        saved["settings"]["include_cloudflare_ip_ranges"].as_bool(),
        Some(true)
    );
    assert_eq!(
        saved["settings"]["include_google_ip_ranges"].as_bool(),
        Some(false)
    );
    for field in ["id", "url", "priority", "weight", "health_check_url"] {
        assert_eq!(saved["proxies"][0][field], config["proxies"][0][field]);
    }
    assert_eq!(saved["targets"], config["targets"]);
    assert_eq!(saved["active_proxy"], config["active_proxy"]);

    let changed = cli_8bnf_run(
        &harness,
        &[
            "targets",
            "ranges",
            "--enable",
            "google",
            "--disable",
            "aws,cloudflare",
            "--format",
            "toon",
        ],
        &[],
    )?;
    assert_eq!(changed.status.code(), Some(0));
    cli_8bnf_clean_output(&changed);
    let report: serde_json::Value =
        toon_rust::try_decode(std::str::from_utf8(&changed.stdout)?, None)?.into();
    assert_eq!(report["enabled_providers"], serde_json::json!(["google"]));
    assert_eq!(report["changed"], true);

    let preserved = format!(
        "{}\n# Preserve formatting when a request makes no change.\n",
        std::fs::read_to_string(&harness.config_path)?
    );
    std::fs::write(&harness.config_path, &preserved)?;
    let unchanged = cli_8bnf_run(
        &harness,
        &["targets", "ranges", "--enable", "google", "--json"],
        &[],
    )?;
    assert_eq!(unchanged.status.code(), Some(0));
    let report: serde_json::Value = serde_json::from_slice(&unchanged.stdout)?;
    assert_eq!(report["changed"], false);
    assert_eq!(std::fs::read_to_string(&harness.config_path)?, preserved);
    Ok(())
}

#[tokio::test]
async fn provider_ranges_reject_invalid_intent_before_writing_and_view_never_creates_config(
) -> anyhow::Result<()> {
    let harness = TestHarness::new().await?;
    let original = std::fs::read(&harness.config_path)?;
    for args in [
        vec!["targets", "ranges", "--enable", "unknown"],
        vec!["targets", "ranges", "--disable", "aws,unknown"],
        vec!["targets", "ranges", "--enable", "aws", "--disable", "aws"],
        vec![
            "targets",
            "ranges",
            "--enable",
            "aws,cloudflare",
            "--disable",
            "cloudflare,google",
            "--json",
        ],
    ] {
        let rejected = cli_8bnf_run(&harness, &args, &[])?;
        assert!(!rejected.status.success());
        assert_eq!(std::fs::read(&harness.config_path)?, original);
    }

    let parent = harness.temp_dir.path().join("view-only");
    let path = parent.join("config.toml");
    let environment = [("RUST_PROXY_CONFIG", path.to_str().unwrap())];
    let viewed = cli_8bnf_run(&harness, &["targets", "ranges"], &environment)?;
    assert_eq!(viewed.status.code(), Some(0));
    let report: serde_json::Value = serde_json::from_slice(&viewed.stdout)?;
    assert_eq!(report["enabled_providers"], serde_json::json!([]));
    assert_eq!(report["changed"], false);
    assert!(!parent.exists(), "view created a config directory or lock");
    let rejected = cli_8bnf_run(
        &harness,
        &["targets", "ranges", "--enable", "aws", "--disable", "aws"],
        &environment,
    )?;
    assert!(!rejected.status.success());
    assert!(
        !parent.exists(),
        "conflicting options created mutation state"
    );
    Ok(())
}

#[tokio::test]
async fn service_install_replacement_dry_run_never_executes_systemd_or_changes_config(
) -> anyhow::Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let harness = TestHarness::new().await?;
    let original_config = std::fs::read(&harness.config_path)?;
    let fake_tools = harness.temp_dir.path().join("service-tools");
    std::fs::create_dir(&fake_tools)?;
    let invocation_log = harness.temp_dir.path().join("systemd-invocations");
    for name in ["systemctl", "systemd-analyze"] {
        let path = fake_tools.join(name);
        std::fs::write(
            &path,
            "#!/bin/sh\nprintf '%s\\n' \"$0 $*\" >> \"$SERVICE_TEST_LOG\"\nexit 1\n",
        )?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755))?;
    }
    for replace in [false, true] {
        let mut json_report = None;
        for (output_flags, output_env, format) in [
            (vec![], vec![], "json"),
            (vec!["--json"], vec![], "json"),
            (vec!["--format", "toon"], vec![], "toon"),
            (vec![], vec![("RUST_PROXY_OUTPUT_FORMAT", "toon")], "toon"),
            (vec![], vec![("TOON_DEFAULT_FORMAT", "toon")], "toon"),
            (vec![], vec![], "plain"),
        ] {
            let mut args = vec![
                "service",
                "install",
                "--config",
                harness.config_path.to_str().unwrap(),
                "--dry-run",
            ];
            if replace {
                args.push("--replace");
            }
            args.extend(output_flags);
            let mut environment = vec![
                ("PATH", fake_tools.to_str().unwrap()),
                ("SERVICE_TEST_LOG", invocation_log.to_str().unwrap()),
            ];
            environment.extend(output_env);
            let result = if format == "plain" {
                operational_tty_run(&harness, &args, &environment).await?
            } else {
                cli_8bnf_run(&harness, &args, &environment)?
            };
            assert!(result.status.success());
            let stdout = std::str::from_utf8(&result.stdout)?;
            if format == "plain" {
                assert!(serde_json::from_str::<serde_json::Value>(stdout).is_err());
                assert!(stdout.contains("[Service]"));
                assert!(stdout.contains("Restart=on-failure"));
                assert!(stdout.contains("systemctl daemon-reload"));
                if replace {
                    assert!(stdout.contains("Preserve a backup"));
                    assert!(stdout.contains("atomically replace"));
                } else {
                    assert!(stdout.contains("preserving any differing existing unit"));
                }
            } else {
                let report = cli_8bnf_machine(&result, format)?;
                assert_eq!(report["ok"], true);
                assert_eq!(report["operation"], "service_install");
                assert_eq!(report["dry_run"], true);
                assert_eq!(report["replace"], replace);
                assert_eq!(
                    report["unit_path"],
                    "/etc/systemd/system/rust_proxy.service"
                );
                assert_eq!(report["changes_service_enablement"], false);
                assert_eq!(report["starts_service"], false);
                let unit = report["unit"].as_str().context("missing generated unit")?;
                assert!(unit.contains("[Service]"));
                assert!(unit.contains("Restart=on-failure"));
                assert!(unit.contains("cleanup-stale --recorded-only"));
                assert!(unit.contains(harness.config_path.to_str().unwrap()));
                assert!(unit.contains(harness.state_dir.to_str().unwrap()));
                let actions = report["actions"]
                    .as_array()
                    .context("missing install actions")?;
                assert_eq!(actions.len(), 3);
                assert!(actions
                    .iter()
                    .all(|step| step.as_str().is_some_and(|s| !s.is_empty())));
                assert!(actions[0]
                    .as_str()
                    .unwrap()
                    .contains("systemd-analyze verify"));
                assert!(actions[2]
                    .as_str()
                    .unwrap()
                    .contains("systemctl daemon-reload"));
                let publication = actions[1].as_str().unwrap();
                if replace {
                    assert!(publication.contains("Preserve a backup"));
                    assert!(publication.contains("atomically replace"));
                } else {
                    assert!(publication.contains("preserving any differing existing unit"));
                }
                if let Some(expected) = &json_report {
                    assert_eq!(&report, expected, "JSON and TOON previews disagree");
                } else {
                    json_report = Some(report);
                }
            }
            assert_eq!(std::fs::read(&harness.config_path)?, original_config);
            assert!(
                !invocation_log.exists(),
                "dry-run executed a systemd command"
            );
        }
    }
    Ok(())
}

#[tokio::test]
async fn service_uninstall_dry_run_needs_no_config_or_system_tools() -> anyhow::Result<()> {
    let harness = TestHarness::new().await?;
    let fake_tools = harness.temp_dir.path().join("uninstall-tools");
    std::fs::create_dir(&fake_tools)?;
    let invocation_log = harness.temp_dir.path().join("uninstall-invocations");
    for program in [
        "systemctl",
        "systemd-analyze",
        "iptables",
        "iptables-restore",
        "ipset",
    ] {
        doctor_test_tool(
            &fake_tools,
            program,
            "printf '%s\\n' \"$0 $*\" >> \"$SERVICE_TEST_LOG\"\nexit 1\n",
        )?;
    }
    let absent_parent = harness.temp_dir.path().join("unused-configuration");
    let absent_config = absent_parent.join("config.toml");
    let absent_state = absent_parent.join("state");
    let malformed_config = harness.temp_dir.path().join("malformed.toml");
    let malformed = b"[invalid TOML that must not be loaded by a preview\n";
    std::fs::write(&malformed_config, malformed)?;

    for config in [&absent_config, &malformed_config] {
        let mut json_report = None;
        for (output_flags, output_env, format) in [
            (vec![], vec![], "json"),
            (vec!["--json"], vec![], "json"),
            (vec!["--format", "toon"], vec![], "toon"),
            (vec![], vec![("RUST_PROXY_OUTPUT_FORMAT", "toon")], "toon"),
            (vec![], vec![("TOON_DEFAULT_FORMAT", "toon")], "toon"),
            (vec![], vec![], "plain"),
        ] {
            let mut args = vec!["service", "uninstall", "--dry-run"];
            args.extend(output_flags);
            let mut environment = vec![
                ("RUST_PROXY_CONFIG", config.to_str().unwrap()),
                ("RUST_PROXY_STATE_DIR", absent_state.to_str().unwrap()),
                ("PATH", fake_tools.to_str().unwrap()),
                ("SERVICE_TEST_LOG", invocation_log.to_str().unwrap()),
            ];
            environment.extend(output_env);
            let result = if format == "plain" {
                operational_tty_run(&harness, &args, &environment).await?
            } else {
                cli_8bnf_run(&harness, &args, &environment)?
            };
            assert!(
                result.status.success(),
                "uninstall preview failed: {result:?}"
            );
            let stdout = std::str::from_utf8(&result.stdout)?;
            if format == "plain" {
                assert!(serde_json::from_str::<serde_json::Value>(stdout).is_err());
                assert!(stdout.contains("rust_proxy.service"));
                assert!(
                    !stdout.contains("[Service]"),
                    "uninstall rendered a new unit"
                );
            } else {
                let report = cli_8bnf_machine(&result, format)?;
                assert_eq!(report["ok"], true);
                assert_eq!(report["operation"], "service_uninstall");
                assert_eq!(report["dry_run"], true);
                assert_eq!(
                    report["unit_path"],
                    "/etc/systemd/system/rust_proxy.service"
                );
                assert!(
                    report.get("unit").is_none(),
                    "uninstall generated a new unit"
                );
                let actions = report["actions"]
                    .as_array()
                    .context("missing uninstall actions")?;
                assert!(!actions.is_empty());
                assert!(actions
                    .iter()
                    .all(|step| step.as_str().is_some_and(|s| !s.is_empty())));
                let mut previous = None;
                for action in [
                    "Inspect",
                    "systemctl stop",
                    "recorded firewall",
                    "systemctl disable",
                    "Archive",
                    "systemctl daemon-reload",
                ] {
                    let index = actions
                        .iter()
                        .position(|step| step.as_str().unwrap().contains(action))
                        .with_context(|| format!("uninstall preview omitted {action}"))?;
                    assert!(
                        previous.is_none_or(|previous| previous < index),
                        "uninstall preview put {action} out of order"
                    );
                    previous = Some(index);
                }
                if let Some(expected) = &json_report {
                    assert_eq!(&report, expected, "JSON and TOON previews disagree");
                } else {
                    json_report = Some(report);
                }
            }
            assert!(
                !absent_parent.exists(),
                "preview created config/state or lock files"
            );
            assert_eq!(std::fs::read(&malformed_config)?, malformed);
            assert!(!invocation_log.exists(), "preview invoked a system tool");
        }
    }
    Ok(())
}

#[tokio::test]
async fn completion_install_and_uninstall_publish_real_scripts_in_xdg_locations(
) -> anyhow::Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let harness = TestHarness::new().await?;
    let data = harness.temp_dir.path().join("completion-data");
    let config = harness.temp_dir.path().join("completion-config");
    let missing_config = harness.temp_dir.path().join("unused/config.toml");
    let environment = [
        ("XDG_DATA_HOME", data.to_str().unwrap()),
        ("XDG_CONFIG_HOME", config.to_str().unwrap()),
        ("RUST_PROXY_CONFIG", missing_config.to_str().unwrap()),
        ("SHELL", "/bin/fish"),
    ];
    for (shell, path) in [
        ("bash", data.join("bash-completion/completions/rust_proxy")),
        ("fish", config.join("fish/completions/rust_proxy.fish")),
        (
            "powershell",
            config.join("powershell/completions/rust_proxy.ps1"),
        ),
        ("elvish", config.join("elvish/lib/rust_proxy.elv")),
    ] {
        let generated = cli_8bnf_run(&harness, &["completions", shell], &environment)?;
        let explicit = cli_8bnf_run(&harness, &["completions", "generate", shell], &environment)?;
        assert!(generated.status.success());
        assert!(explicit.status.success());
        assert!(!generated.stdout.is_empty());
        assert_eq!(generated.stdout, explicit.stdout);

        let preview = cli_8bnf_run(
            &harness,
            &["completions", "install", "--shell", shell, "--dry-run"],
            &environment,
        )?;
        assert!(preview.status.success());
        let preview = cli_8bnf_machine(&preview, "json")?;
        assert_eq!(preview["operation"], "completions_install");
        assert_eq!(preview["dry_run"], true);
        assert_eq!(preview["installed"], false);
        assert_eq!(preview["path"], path.to_str().unwrap());
        assert_eq!(preview["shell"], shell);
        assert!(!path.parent().unwrap().exists());

        // Detection is exercised by a real child; the other shells exercise
        // an explicit override of the inherited fish preference.
        let install_args = if shell == "fish" {
            vec!["completions", "install"]
        } else {
            vec!["completions", "install", "--shell", shell]
        };
        let installed = cli_8bnf_run(&harness, &install_args, &environment)?;
        assert!(installed.status.success());
        let installed = cli_8bnf_machine(&installed, "json")?;
        assert_eq!(installed["ok"], true);
        assert_eq!(installed["installed"], true);
        assert_eq!(installed["dry_run"], false);
        assert_eq!(installed["path"], path.to_str().unwrap());
        if shell == "elvish" {
            assert_eq!(
                installed["activation_hint"],
                format!(
                    "Add to {}: use rust_proxy",
                    config.join("elvish/rc.elv").display()
                )
            );
        }
        assert_eq!(std::fs::read(&path)?, generated.stdout);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640))?;
        let mut repeated_args = install_args.clone();
        repeated_args.extend(["--format", "toon"]);
        let repeated = cli_8bnf_run(&harness, &repeated_args, &environment)?;
        assert!(repeated.status.success());
        let repeated = cli_8bnf_machine(&repeated, "toon")?;
        assert_eq!(repeated["installed"], true);
        assert_eq!(repeated["created_dir"], false);
        assert_eq!(std::fs::read(&path)?, generated.stdout);
        assert_eq!(
            std::fs::metadata(&path)?.permissions().mode() & 0o777,
            0o640
        );

        for removed in [true, false] {
            let format = if removed { "json" } else { "toon" };
            let uninstalled = cli_8bnf_run(
                &harness,
                &[
                    "completions",
                    "uninstall",
                    "--shell",
                    shell,
                    "--format",
                    format,
                ],
                &environment,
            )?;
            assert!(uninstalled.status.success());
            let uninstalled = cli_8bnf_machine(&uninstalled, format)?;
            assert_eq!(uninstalled["ok"], true);
            assert_eq!(uninstalled["operation"], "completions_uninstall");
            assert_eq!(uninstalled["dry_run"], false);
            assert_eq!(uninstalled["results"].as_array().unwrap().len(), 1);
            assert_eq!(uninstalled["results"][0]["removed"], removed);
            assert_eq!(uninstalled["results"][0]["path"], path.to_str().unwrap());
            assert!(!path.exists());
        }
    }
    assert!(!missing_config.parent().unwrap().exists());
    Ok(())
}

#[tokio::test]
async fn completion_previews_preserve_files_and_uninstall_does_not_follow_symlinks(
) -> anyhow::Result<()> {
    let harness = TestHarness::new().await?;
    let data = harness.temp_dir.path().join("preview-data");
    let config = harness.temp_dir.path().join("preview-config");
    let environment = [
        ("XDG_DATA_HOME", data.to_str().unwrap()),
        ("XDG_CONFIG_HOME", config.to_str().unwrap()),
    ];
    let preview = cli_8bnf_run(
        &harness,
        &["completions", "uninstall", "--all", "--dry-run"],
        &environment,
    )?;
    assert!(preview.status.success());
    let preview = cli_8bnf_machine(&preview, "json")?;
    assert_eq!(preview["dry_run"], true);
    let results = preview["results"]
        .as_array()
        .context("completion previews")?;
    assert_eq!(results.len(), 5);
    for shell in ["bash", "zsh", "fish", "powershell", "elvish"] {
        assert!(results
            .iter()
            .any(|result| result["shell"] == shell && result["removed"] == false));
    }
    assert!(!data.exists());
    assert!(!config.exists());
    // Empty/relative XDG values must fall back to the standard user directory,
    // never select a completion-like path relative to the caller's workspace.
    let base = directories::BaseDirs::new().context("test home directory")?;
    for invalid_xdg in ["", "relative-completion-root"] {
        let invalid_environment = [
            ("XDG_DATA_HOME", invalid_xdg),
            ("XDG_CONFIG_HOME", invalid_xdg),
        ];
        for (shell, expected) in [
            (
                "bash",
                base.home_dir()
                    .join(".local/share/bash-completion/completions/rust_proxy"),
            ),
            (
                "fish",
                base.home_dir()
                    .join(".config/fish/completions/rust_proxy.fish"),
            ),
        ] {
            for action in ["install", "uninstall"] {
                let preview = cli_8bnf_run(
                    &harness,
                    &["completions", action, "--shell", shell, "--dry-run"],
                    &invalid_environment,
                )?;
                assert!(preview.status.success());
                assert!(
                    String::from_utf8_lossy(&preview.stdout).contains(expected.to_str().unwrap())
                );
            }
        }
    }
    for args in [
        vec!["completions", "install", "--shell", "unsupported-shell"],
        vec!["completions", "uninstall", "--all", "--shell", "bash"],
        vec!["completions", "bash", "install"],
    ] {
        assert!(!cli_8bnf_run(&harness, &args, &environment)?
            .status
            .success());
        assert!(!data.exists());
        assert!(!config.exists());
    }

    let path = data.join("bash-completion/completions/rust_proxy");
    std::fs::create_dir_all(path.parent().unwrap())?;
    let managed = harness.temp_dir.path().join("managed-completion.bash");
    std::fs::write(&managed, "# operator-managed completion\n")?;
    std::os::unix::fs::symlink(&managed, &path)?;
    let installed = cli_8bnf_run(
        &harness,
        &["completions", "install", "--shell", "bash"],
        &environment,
    )?;
    assert!(installed.status.success());
    assert!(std::fs::symlink_metadata(&path)?.file_type().is_symlink());
    let script = std::fs::read(&managed)?;
    let generated = cli_8bnf_run(&harness, &["completions", "bash"], &environment)?;
    assert_eq!(script, generated.stdout);
    let preview = cli_8bnf_run(
        &harness,
        &["completions", "uninstall", "--shell", "bash", "--dry-run"],
        &environment,
    )?;
    assert!(preview.status.success());
    assert_eq!(std::fs::read(&path)?, script);
    let removed = cli_8bnf_run(
        &harness,
        &["completions", "uninstall", "--shell", "bash"],
        &environment,
    )?;
    assert!(removed.status.success());
    assert!(std::fs::symlink_metadata(&path).is_err());
    assert_eq!(std::fs::read(&managed)?, script);
    Ok(())
}

#[tokio::test]
async fn global_path_selectors_override_environment_for_cli_and_service_operations(
) -> anyhow::Result<()> {
    let mut harness = TestHarness::new().await?;
    harness.temp_dir.disable_cleanup(true);
    let environment_proxy = cli_8bnf_run(
        &harness,
        &["proxy", "add", "environment-only", "http://127.0.0.1:12345"],
        &[],
    )?;
    assert!(environment_proxy.status.success());
    let original_config = std::fs::read(&harness.config_path)?;
    let original_state = std::fs::read(harness.state_dir.join("state.json")).ok();
    let selected_config = harness.temp_dir.path().join("selected config/config.toml");
    let selected_state = harness.temp_dir.path().join("selected state");
    let xdg_config = harness.temp_dir.path().join("unused-xdg-config");
    let xdg_state = harness.temp_dir.path().join("unused-xdg-state");
    let environment = [
        ("XDG_CONFIG_HOME", xdg_config.to_str().unwrap()),
        ("XDG_STATE_HOME", xdg_state.to_str().unwrap()),
    ];
    let run = |args: &[&str]| cli_8bnf_run(&harness, args, &environment);
    let config = selected_config.to_str().unwrap();
    let state = selected_state.to_str().unwrap();

    let initialized = run(&["--config", config, "--state-dir", state, "init"])?;
    assert!(initialized.status.success());
    let initialized: serde_json::Value = serde_json::from_slice(&initialized.stdout)?;
    assert_eq!(initialized["config_path"], config);
    assert_eq!(
        initialized["state_path"],
        selected_state.join("state.json").to_str().unwrap()
    );
    assert_eq!(initialized["created"], true);
    // Global selectors also work after nested subcommands and between a
    // parent command and its subcommand, including filenames with spaces.
    let added = run(&[
        "proxy",
        "add",
        "selected-only",
        "http://127.0.0.1:12346",
        "--config",
        config,
        "--state-dir",
        state,
    ])?;
    assert!(added.status.success());
    let activated = run(&[
        "activate",
        "--state-dir",
        state,
        "selected-only",
        "--config",
        config,
    ])?;
    assert!(activated.status.success());
    let activation = cli_8bnf_machine(&activated, "json")?;
    assert_eq!(activation["result"], "saved");
    assert_eq!(activation["active_proxy"], "selected-only");
    assert_eq!(activation["config_path"], config);
    assert_eq!(
        activation["state_path"],
        selected_state.join("state.json").to_str().unwrap()
    );
    assert_eq!(activation["daemon_requested"], false);
    let selected = run(&[
        "proxy",
        "--config",
        config,
        "list",
        "--json",
        "--state-dir",
        state,
    ])?;
    assert!(selected.status.success());
    let selected: serde_json::Value = serde_json::from_slice(&selected.stdout)?;
    assert_eq!(selected.as_array().context("selected proxies")?.len(), 1);
    assert_eq!(selected[0]["id"], "selected-only");
    let saved_state: serde_json::Value =
        serde_json::from_slice(&std::fs::read(selected_state.join("state.json"))?)?;
    assert!(saved_state["proxies"]["selected-only"]["activated_at"].is_string());

    let checked = run(&["check", "--json", "--config", config, "--state-dir", state])?;
    assert!(checked.status.success());
    let checked: serde_json::Value = serde_json::from_slice(&checked.stdout)?;
    assert_eq!(checked["valid"], true);
    assert_eq!(checked["config_path"], config);
    // Omitting either flag retains that selector's independent environment
    // fallback; choosing a config never silently redirects state with it.
    let environment_selected = run(&["proxy", "list", "--json"])?;
    assert!(environment_selected.status.success());
    let environment_selected: serde_json::Value =
        serde_json::from_slice(&environment_selected.stdout)?;
    assert_eq!(environment_selected[0]["id"], "environment-only");
    for (args, expected_config, expected_state) in [
        (
            vec!["init", "--config", config],
            &selected_config,
            &harness.state_dir,
        ),
        (
            vec!["init", "--state-dir", state],
            &harness.config_path,
            &selected_state,
        ),
    ] {
        let result = run(&args)?;
        assert!(result.status.success());
        let result: serde_json::Value = serde_json::from_slice(&result.stdout)?;
        assert_eq!(result["config_path"], expected_config.to_str().unwrap());
        assert_eq!(
            result["state_path"],
            expected_state.join("state.json").to_str().unwrap()
        );
    }

    let unit_path = harness.temp_dir.path().join("selected.service");
    let generated = run(&[
        "service",
        "generate",
        "--config",
        config,
        "--state-dir",
        state,
        "--output",
        unit_path.to_str().unwrap(),
        "--hardened",
    ])?;
    assert!(generated.status.success());
    let generation = cli_8bnf_machine(&generated, "json")?;
    assert_eq!(generation["ok"], true);
    assert_eq!(generation["operation"], "service_generate");
    assert_eq!(generation["unit_path"], unit_path.to_str().unwrap());
    assert_eq!(generation["installed"], false);
    assert_eq!(generation["hardened"], true);
    let generated = std::fs::read_to_string(&unit_path)?;
    let install_preview = run(&[
        "--config",
        config,
        "service",
        "--state-dir",
        state,
        "install",
        "--dry-run",
    ])?;
    assert!(install_preview.status.success());
    let install_preview = cli_8bnf_machine(&install_preview, "json")?;
    for unit in [
        generated,
        install_preview["unit"].as_str().unwrap().to_owned(),
    ] {
        assert!(unit.contains(&format!("Environment=\"RUST_PROXY_CONFIG={config}\"")));
        assert!(unit.contains(&format!("Environment=\"RUST_PROXY_STATE_DIR={state}\"")));
        assert!(!unit.contains(&format!(
            "RUST_PROXY_CONFIG={}",
            harness.config_path.display()
        )));
        assert!(!unit.contains(&format!(
            "RUST_PROXY_STATE_DIR={}",
            harness.state_dir.display()
        )));
    }
    for flag in ["--config", "--state-dir"] {
        assert!(!run(&["init", flag, ""])?.status.success());
    }
    assert_eq!(std::fs::read(&harness.config_path)?, original_config);
    assert_eq!(
        std::fs::read(harness.state_dir.join("state.json")).ok(),
        original_state
    );
    assert!(!xdg_config.exists());
    assert!(!xdg_state.exists());
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn global_path_selectors_bind_daemon_status_reload_and_persisted_traffic(
) -> anyhow::Result<()> {
    use std::time::{Duration, Instant};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    anyhow::ensure!(
        unsafe { libc::geteuid() } != 0,
        "selected-path daemon seam requires non-root"
    );
    let mut harness = TestHarness::new().await?;
    harness.temp_dir.disable_cleanup(true);
    let proxy = MockProxy::new(0, MockBehavior::TunnelEcho).await?;
    let original_config = std::fs::read(&harness.config_path)?;
    let original_state = std::fs::read(harness.state_dir.join("state.json")).ok();
    let selected_config = harness.temp_dir.path().join("daemon config.toml");
    let selected_state = harness.temp_dir.path().join("daemon state");
    let mut selected = cli_8bnf_config(&harness)?;
    selected["proxies"][0]["url"] = format!("http://127.0.0.1:{}", proxy.port).into();
    std::fs::write(&selected_config, toml::to_string(&selected)?)?;
    let log_path = harness.temp_dir.path().join("selected-daemon.stderr.log");
    let child = std::process::Command::new(env!("CARGO_BIN_EXE_rust_proxy"))
        .arg("daemon")
        .arg("--config")
        .arg(&selected_config)
        .arg("--state-dir")
        .arg(&selected_state)
        .env("RUST_PROXY_CONFIG", &harness.config_path)
        .env("RUST_PROXY_STATE_DIR", &harness.state_dir)
        .env("RUST_PROXY_TEST_MODE", "1")
        .env("RUST_PROXY_TEST_ORIGINAL_DST", "192.0.2.44:443")
        .env_remove("NOTIFY_SOCKET")
        .env("RUST_LOG", "debug")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::fs::File::create(&log_path)?)
        .spawn()?;
    struct SelectedPathsDaemon(std::process::Child);
    impl Drop for SelectedPathsDaemon {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let mut daemon = SelectedPathsDaemon(child);
    let config = selected_config.to_str().unwrap();
    let state = selected_state.to_str().unwrap();
    let mut previous_generation = 0;
    for round in 0..2 {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            anyhow::ensure!(
                daemon.0.try_wait()?.is_none(),
                "selected-path daemon exited early"
            );
            let observed = cli_8bnf_run(
                &harness,
                &["status", "--config", config, "--json", "--state-dir", state],
                &[],
            )?;
            assert!(observed.status.success());
            let observed: serde_json::Value = serde_json::from_slice(&observed.stdout)?;
            let generation =
                observed["daemon"]["snapshot"]["applied"]["config_generation"].as_u64();
            if observed["daemon_running"] == true
                && generation.is_some_and(|generation| generation > previous_generation)
            {
                assert_eq!(
                    observed["daemon"]["snapshot"]["identity"]["pid"],
                    daemon.0.id()
                );
                assert_eq!(observed["daemon"]["snapshot"]["config_path"], config);
                previous_generation = generation.context("applied generation")?;
                break;
            }
            anyhow::ensure!(
                Instant::now() < deadline,
                "selected-path daemon never became ready or reloaded: {observed}; {}",
                std::fs::read_to_string(&log_path).unwrap_or_default()
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        tokio::time::timeout(Duration::from_secs(3), async {
            let mut client =
                tokio::net::TcpStream::connect(("127.0.0.1", harness.listen_port())).await?;
            let payload = b"explicit-path-selection-relay";
            client.write_all(payload).await?;
            let mut echoed = vec![0; payload.len()];
            client.read_exact(&mut echoed).await?;
            assert_eq!(echoed, payload);
            client.shutdown().await?;
            let mut tail = Vec::new();
            client.read_to_end(&mut tail).await?;
            assert!(tail.is_empty());
            Ok::<_, anyhow::Error>(())
        })
        .await??;
        if round == 0 {
            let reloaded = cli_8bnf_run(
                &harness,
                &["--config", config, "--state-dir", state, "reload"],
                &[],
            )?;
            assert!(reloaded.status.success());
            let reloaded: serde_json::Value = serde_json::from_slice(&reloaded.stdout)?;
            assert_eq!(reloaded["signal_sent"], true);
            assert_eq!(reloaded["pid"], daemon.0.id());
        }
    }
    assert_eq!(proxy.get_requests().len(), 2);
    assert!(proxy
        .get_requests()
        .iter()
        .all(|request| request.request_line == "CONNECT 192.0.2.44:443 HTTP/1.1"));
    // SAFETY: this child is owned and unreaped, so its PID cannot be reused.
    anyhow::ensure!(
        unsafe { libc::kill(daemon.0.id() as i32, libc::SIGTERM) } == 0,
        "failed stopping selected-path daemon"
    );
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        if let Some(status) = daemon.0.try_wait()? {
            anyhow::ensure!(
                status.success(),
                "selected-path daemon failed shutdown: {status}"
            );
            break;
        }
        anyhow::ensure!(
            Instant::now() < deadline,
            "selected-path daemon did not stop"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let persisted: serde_json::Value =
        serde_json::from_slice(&std::fs::read(selected_state.join("state.json"))?)?;
    let expected_bytes = 2 * b"explicit-path-selection-relay".len() as u64;
    assert_eq!(
        persisted["proxies"]["test-proxy"]["bytes_sent"],
        expected_bytes
    );
    assert_eq!(
        persisted["proxies"]["test-proxy"]["bytes_received"],
        expected_bytes
    );
    assert!(selected_state.join("runtime.json").is_file());
    assert_eq!(std::fs::read(&harness.config_path)?, original_config);
    assert_eq!(
        std::fs::read(harness.state_dir.join("state.json")).ok(),
        original_state
    );
    Ok(())
}

/// Make one real CLI wait on the old directory while a second CLI publishes
/// at the same absolute path in its replacement. The first must report that
/// its requested edit could not reach the selected directory.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn config_directory_replacement_preserves_concurrent_cli_edits() -> anyhow::Result<()> {
    use std::os::fd::AsRawFd;
    use tokio::process::Command;

    let work = tempfile::tempdir()?;
    let live = work.path().join("live");
    let retired = work.path().join("retired");
    let config = live.join("config.toml");
    std::fs::create_dir(&live)?;
    std::fs::write(&config, r#"targets = ["old.test"]"#)?;
    let gate = std::fs::File::open(&live)?;
    // SAFETY: the File owns this descriptor until both CLI writers have started.
    anyhow::ensure!(unsafe { libc::flock(gate.as_raw_fd(), libc::LOCK_EX) } == 0);

    let add = |domain: &str| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_rust_proxy"));
        cmd.arg("--config")
            .arg(&config)
            .args(["targets", "add", domain])
            .kill_on_drop(true);
        cmd
    };
    let mut first = add("first.test")
        .stderr(std::process::Stdio::piped())
        .spawn()?;
    let pid = first.id().context("missing CLI pid")?;
    let fds = std::path::PathBuf::from(format!("/proc/{pid}/fd"));
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        loop {
            anyhow::ensure!(
                first.try_wait()?.is_none(),
                "first writer exited before rotation"
            );
            if std::fs::read_dir(&fds)?
                .flatten()
                .any(|entry| std::fs::read_link(entry.path()).is_ok_and(|path| path == live))
            {
                return Ok::<_, anyhow::Error>(());
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    })
    .await
    .context("first writer did not reach held directory")??;
    std::fs::rename(&live, &retired)?;
    std::fs::create_dir(&live)?;
    std::fs::write(&config, r#"targets = ["new.test"]"#)?;
    let replacement = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        add("second.test").output(),
    )
    .await??;
    anyhow::ensure!(
        replacement.status.success(),
        "replacement writer: {replacement:?}"
    );
    drop(gate);
    let first =
        tokio::time::timeout(std::time::Duration::from_secs(2), first.wait_with_output()).await??;
    assert!(!first.status.success());
    assert!(String::from_utf8_lossy(&first.stderr).contains("Configuration was not written"));
    for (path, expected) in [
        (retired.join("config.toml"), &["old.test"][..]),
        (config, &["new.test", "second.test"][..]),
    ] {
        let content = std::fs::read_to_string(path)?;
        let config: toml::Value = toml::from_str(&content)?;
        let targets = config["targets"].as_array().context("missing targets")?;
        let domains: Vec<_> = targets.iter().filter_map(toml::Value::as_str).collect();
        assert_eq!(domains, expected);
    }
    Ok(())
}
