#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::time::{Duration, Instant};

const SUITE_BIN_NAME: &str = "dotrs-compression-test-suite";
const WSL_TARGET_DIR: &str = "/home/dotrs/.cache/dotrs-compression-target";

struct RunMetrics {
    lib_elapsed: Duration,
    suite_elapsed: Duration,
    test_elapsed: Duration,
    pass_count: usize,
}

fn resolve_workspace_root() -> Result<PathBuf, String> {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .parent()
        .and_then(|p| p.parent())
        .map(Path::to_path_buf)
        .ok_or_else(|| String::from("ワークスペースルートを解決できませんでした"))
}

fn local_suite_binary_path(workspace_root: &Path, bin_name: &str) -> PathBuf {
    let base = match std::env::var_os("CARGO_TARGET_DIR") {
        Some(dir) if !dir.is_empty() => {
            let path = PathBuf::from(dir);
            if path.is_absolute() {
                path
            } else {
                workspace_root.join(path)
            }
        }
        _ => workspace_root.join("target"),
    };
    base.join("debug").join(bin_name)
}

fn measure_build_step(label: &str, phase: &str, cmd: &mut Command) -> Result<Duration, String> {
    let start = Instant::now();
    let status = cmd
        .status()
        .map_err(|e| format!("[{label}] ({phase}) cargo build の起動に失敗しました: {e}"))?;
    let elapsed = start.elapsed();

    if !status.success() {
        return Err(format!(
            "[{label}] ({phase}) ビルドに失敗しました (code: {:?})",
            status.code()
        ));
    }

    println!("[{phase}] ビルド完了: {:.3} 秒", elapsed.as_secs_f64());
    Ok(elapsed)
}

fn measure_local_build(
    label: &str,
    workspace_root: &Path,
) -> Result<(Duration, Duration), String> {
    println!("--- [{label}] Phase 1/2: ライブラリ本体 (.rlib) ビルド計測 ---");
    let mut lib_cmd = Command::new("cargo");
    lib_cmd.current_dir(workspace_root).args(["build", "--lib"]);
    let lib_elapsed = measure_build_step(label, "Phase 1: lib", &mut lib_cmd)?;

    println!("--- [{label}] Phase 2/2: テストスイート ({SUITE_BIN_NAME}) ビルド計測 ---");
    let mut suite_cmd = Command::new("cargo");
    suite_cmd.current_dir(workspace_root).args([
        "build",
        "--bin",
        SUITE_BIN_NAME,
        "-p",
        SUITE_BIN_NAME,
    ]);
    let suite_elapsed = measure_build_step(label, "Phase 2: suite", &mut suite_cmd)?;

    Ok((lib_elapsed, suite_elapsed))
}

fn execute_and_verify_suite(
    label: &str,
    cmd: &mut Command,
) -> Result<(Duration, usize), String> {
    let start = Instant::now();
    let child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("[{label}] テストバイナリの起動に失敗しました: {e}"))?;

    let output = child
        .wait_with_output()
        .map_err(|e| format!("[{label}] テストバイナリの完了待機に失敗しました: {e}"))?;
    let test_elapsed = start.elapsed();

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    print!("{stdout}");

    if !output.status.success() {
        return Err(format!(
            "[{label}] テストバイナリが異常終了しました (code: {:?})\nstderr: {stderr}",
            output.status.code()
        ));
    }
    if stdout.lines().any(|line| line.starts_with("FAIL:")) {
        return Err(format!("[{label}] 失敗したテスト項目が検出されました"));
    }

    let pass_count = stdout
        .lines()
        .filter(|line| line.starts_with("PASS:"))
        .count();
    if pass_count == 0 {
        return Err(format!(
            "[{label}] PASS: 出力が 1 件も検出されませんでした"
        ));
    }

    println!(
        "[{label}] テスト実行完了: {pass_count} 件 PASS ({:.3} 秒)",
        test_elapsed.as_secs_f64()
    );
    Ok((test_elapsed, pass_count))
}

#[cfg(target_os = "windows")]
mod host {
    use super::{
        RunMetrics, SUITE_BIN_NAME, WSL_TARGET_DIR, execute_and_verify_suite,
        local_suite_binary_path, measure_build_step, measure_local_build, resolve_workspace_root,
    };
    use std::path::Path;
    use std::process::{Command, Stdio};

    const DEFAULT_DEBIAN_DISTRO: &str = "dotrs-debian";
    const DEFAULT_ALPINE_DISTRO: &str = "dotrs-alpine";

    struct WslEnvConfig {
        has_env_file: bool,
        wsl_workspace_dir: String,
        primary_distro: String,
        musl_distro: String,
    }

    fn windows_path_to_wsl(win_path: &str) -> String {
        let clean = win_path.strip_prefix(r"\\?\").unwrap_or(win_path);
        let mut chars = clean.chars();
        if let (Some(drive), Some(':')) = (chars.next(), chars.next())
            && drive.is_ascii_alphabetic()
        {
            let rest = chars
                .as_str()
                .trim_start_matches(['\\', '/'])
                .replace('\\', "/");
            let lower = drive.to_ascii_lowercase();
            if rest.is_empty() {
                return format!("/mnt/{lower}");
            }
            return format!("/mnt/{lower}/{rest}");
        }
        clean.replace('\\', "/")
    }

    fn skip_ws(bytes: &[u8], mut idx: usize) -> usize {
        while let Some(&b) = bytes.get(idx) {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                idx += 1;
            } else {
                break;
            }
        }
        idx
    }

    fn parse_json_string(src: &str, start_quote: usize) -> Option<(String, usize)> {
        let rest = src.get(start_quote..)?;
        let mut chars = rest.char_indices();
        if chars.next()?.1 != '"' {
            return None;
        }
        let mut out = String::new();
        while let Some((off, ch)) = chars.next() {
            match ch {
                '"' => return Some((out, start_quote + off + 1)),
                '\\' => {
                    let (_, esc) = chars.next()?;
                    match esc {
                        '"' => out.push('"'),
                        '\\' => out.push('\\'),
                        '/' => out.push('/'),
                        'n' => out.push('\n'),
                        'r' => out.push('\r'),
                        't' => out.push('\t'),
                        other => out.push(other),
                    }
                }
                c => out.push(c),
            }
        }
        None
    }

    fn find_field_value_start(obj: &str, key: &str) -> Option<usize> {
        let bytes = obj.as_bytes();
        let mut idx = skip_ws(bytes, 0);
        if bytes.get(idx) != Some(&b'{') {
            return None;
        }
        idx += 1;
        let mut depth: usize = 1;
        let mut expect_key = true;

        while let Some(&b) = bytes.get(idx) {
            if depth == 1 && expect_key {
                idx = skip_ws(bytes, idx);
                match bytes.get(idx) {
                    Some(&b'}') => return None,
                    Some(&b'"') => {
                        let (parsed_key, after_key) = parse_json_string(obj, idx)?;
                        let colon = skip_ws(bytes, after_key);
                        if bytes.get(colon) != Some(&b':') {
                            return None;
                        }
                        let val_start = skip_ws(bytes, colon + 1);
                        if parsed_key == key {
                            return Some(val_start);
                        }
                        idx = val_start;
                        expect_key = false;
                        continue;
                    }
                    _ => return None,
                }
            }

            match b {
                b'"' => {
                    let (_, after_str) = parse_json_string(obj, idx)?;
                    idx = after_str;
                }
                b'{' | b'[' => {
                    depth += 1;
                    idx += 1;
                }
                b'}' | b']' => {
                    depth -= 1;
                    idx += 1;
                    if depth == 0 {
                        return None;
                    }
                }
                b',' if depth == 1 => {
                    expect_key = true;
                    idx += 1;
                }
                _ => {
                    idx += 1;
                }
            }
        }
        None
    }

    fn extract_string_field(obj: &str, key: &str) -> Option<String> {
        let start = find_field_value_start(obj, key)?;
        parse_json_string(obj, start).map(|(val, _)| val)
    }

    fn load_wsl_config(workspace_root: &Path) -> WslEnvConfig {
        let wsl_workspace_dir = windows_path_to_wsl(&workspace_root.to_string_lossy());
        let mut cfg = WslEnvConfig {
            has_env_file: false,
            wsl_workspace_dir,
            primary_distro: String::from(DEFAULT_DEBIAN_DISTRO),
            musl_distro: String::from(DEFAULT_ALPINE_DISTRO),
        };

        let wsl_env_path = workspace_root.join("../dotrs/target/wsl-env.json");
        if let Ok(raw) = std::fs::read_to_string(&wsl_env_path) {
            cfg.has_env_file = true;
            if let Some(p) = extract_string_field(&raw, "primary_distro")
                && !p.is_empty()
            {
                cfg.primary_distro = p;
            }
            if let Some(m) = extract_string_field(&raw, "musl_distro")
                && !m.is_empty()
            {
                cfg.musl_distro = m;
            }
        } else {
            println!(
                "INFO: ../dotrs/target/wsl-env.json が未存在のため既定ディストロ ({DEFAULT_DEBIAN_DISTRO} / {DEFAULT_ALPINE_DISTRO}) を使用します。"
            );
        }

        cfg
    }

    fn shell_single_quote(s: &str) -> String {
        format!("'{}'", s.replace('\'', "'\"'\"'"))
    }

    fn wsl_cargo_build_script(workspace_dir: &str, target_dir: &str, cargo_args: &str) -> String {
        format!(
            "export PATH=\"$HOME/.cargo/bin:/usr/local/bin:$PATH\" && cd {} && CARGO_TARGET_DIR={} cargo build {}",
            shell_single_quote(workspace_dir),
            shell_single_quote(target_dir),
            cargo_args
        )
    }

    fn run_wsl_stage(
        distro: &str,
        stage_title: &str,
        label: &str,
        workspace_dir: &str,
        has_env_file: bool,
    ) -> Result<RunMetrics, String> {
        println!("\n=== {stage_title} ===");

        // WSL VM のコールド起動遅延をビルド計測から除外するための事前ウォームアップ
        let warmup = Command::new("wsl.exe")
            .env("WSL_UTF8", "1")
            .args(["-d", distro, "--", "true"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output();
        match warmup {
            Ok(out) if out.status.success() => {}
            Ok(out) => {
                let err_detail = String::from_utf8_lossy(&out.stderr);
                if !has_env_file {
                    return Err(format!(
                        "../dotrs/target/wsl-env.json が未生成であり、WSL 環境 '{distro}' を起動できませんでした。先に `dotrs` 側で `cargo setup-wsl` を実行してください。\n{err_detail}"
                    ));
                }
                return Err(format!(
                    "WSL 環境 '{distro}' の起動に失敗しました。\n{err_detail}"
                ));
            }
            Err(e) => {
                return Err(format!("wsl.exe による '{distro}' 起動に失敗しました: {e}"));
            }
        }

        println!("--- [{label}] Phase 1/2: ライブラリ本体 (.rlib) ビルド計測 ---");
        let lib_script = wsl_cargo_build_script(workspace_dir, WSL_TARGET_DIR, "--lib");
        let mut lib_cmd = Command::new("wsl.exe");
        lib_cmd
            .env("WSL_UTF8", "1")
            .args(["-d", distro, "--", "sh", "-lc", &lib_script]);
        let lib_elapsed = measure_build_step(label, "Phase 1: lib", &mut lib_cmd)?;

        println!("--- [{label}] Phase 2/2: テストスイート ({SUITE_BIN_NAME}) ビルド計測 ---");
        let suite_args = format!("--bin {SUITE_BIN_NAME} -p {SUITE_BIN_NAME}");
        let suite_script = wsl_cargo_build_script(workspace_dir, WSL_TARGET_DIR, &suite_args);
        let mut suite_cmd = Command::new("wsl.exe");
        suite_cmd
            .env("WSL_UTF8", "1")
            .args(["-d", distro, "--", "sh", "-lc", &suite_script]);
        let suite_elapsed = measure_build_step(label, "Phase 2: suite", &mut suite_cmd)?;

        let suite_bin = format!(
            "{}/debug/{SUITE_BIN_NAME}",
            WSL_TARGET_DIR.trim_end_matches('/')
        );
        let run_script = format!(
            "cd {} && exec {}",
            shell_single_quote(workspace_dir),
            shell_single_quote(&suite_bin)
        );
        let mut run_cmd = Command::new("wsl.exe");
        run_cmd
            .env("WSL_UTF8", "1")
            .args(["-d", distro, "--", "sh", "-lc", &run_script]);
        let (test_elapsed, pass_count) = execute_and_verify_suite(label, &mut run_cmd)?;

        Ok(RunMetrics {
            lib_elapsed,
            suite_elapsed,
            test_elapsed,
            pass_count,
        })
    }

    pub fn run_all() -> Result<(), String> {
        let workspace_root = resolve_workspace_root()?;
        let cfg = load_wsl_config(&workspace_root);

        println!("=== [Stage 1/3] Windows (x86_64-pc-windows-msvc) ビルド＆実機テスト ===");
        let (win_lib_elapsed, win_suite_elapsed) =
            measure_local_build("Windows MSVC", &workspace_root)?;

        let win_bin = local_suite_binary_path(&workspace_root, &format!("{SUITE_BIN_NAME}.exe"));
        let mut win_run_cmd = Command::new(win_bin);
        win_run_cmd.current_dir(&workspace_root);
        let (win_test_elapsed, win_pass_count) =
            execute_and_verify_suite("Windows MSVC", &mut win_run_cmd)?;
        let win_metrics = RunMetrics {
            lib_elapsed: win_lib_elapsed,
            suite_elapsed: win_suite_elapsed,
            test_elapsed: win_test_elapsed,
            pass_count: win_pass_count,
        };

        let deb_label = format!("WSL Debian glibc ({})", cfg.primary_distro);
        let deb_metrics = run_wsl_stage(
            &cfg.primary_distro,
            &format!("[Stage 2/3] {deb_label} ビルド＆実機テスト"),
            &deb_label,
            &cfg.wsl_workspace_dir,
            cfg.has_env_file,
        )?;

        let alp_label = format!("WSL Alpine musl ({})", cfg.musl_distro);
        let alp_metrics = run_wsl_stage(
            &cfg.musl_distro,
            &format!("[Stage 3/3] {alp_label} ビルド＆実機テスト"),
            &alp_label,
            &cfg.wsl_workspace_dir,
            cfg.has_env_file,
        )?;

        println!("\n=== 全 3 環境テスト検証サマリー ===");
        println!(
            "  [PASS] {:<32} ({:>3} 件) : lib {:.3} 秒 | suite {:.3} 秒 | test {:.3} 秒",
            "Windows (x86_64-pc-windows-msvc)",
            win_metrics.pass_count,
            win_metrics.lib_elapsed.as_secs_f64(),
            win_metrics.suite_elapsed.as_secs_f64(),
            win_metrics.test_elapsed.as_secs_f64()
        );
        println!(
            "  [PASS] {:<32} ({:>3} 件) : lib {:.3} 秒 | suite {:.3} 秒 | test {:.3} 秒",
            deb_label,
            deb_metrics.pass_count,
            deb_metrics.lib_elapsed.as_secs_f64(),
            deb_metrics.suite_elapsed.as_secs_f64(),
            deb_metrics.test_elapsed.as_secs_f64()
        );
        println!(
            "  [PASS] {:<32} ({:>3} 件) : lib {:.3} 秒 | suite {:.3} 秒 | test {:.3} 秒",
            alp_label,
            alp_metrics.pass_count,
            alp_metrics.lib_elapsed.as_secs_f64(),
            alp_metrics.suite_elapsed.as_secs_f64(),
            alp_metrics.test_elapsed.as_secs_f64()
        );
        println!("\n全 3 環境のビルド・実機テスト検証が正常に完了しました！");
        Ok(())
    }
}

#[cfg(not(target_os = "windows"))]
mod host {
    use super::{
        RunMetrics, SUITE_BIN_NAME, execute_and_verify_suite, local_suite_binary_path,
        measure_local_build, resolve_workspace_root,
    };
    use std::process::Command;

    pub fn run_all() -> Result<(), String> {
        let workspace_root = resolve_workspace_root()?;
        println!("=== [1/2] Linux 2段階ビルド＆所要時間計測 ===");
        let (lib_elapsed, suite_elapsed) = measure_local_build("Linux", &workspace_root)?;

        println!("\n=== [2/2] Linux 実機バイナリ (#![no_std]) テスト実行 ===");
        let bin = local_suite_binary_path(&workspace_root, SUITE_BIN_NAME);
        let mut run_cmd = Command::new(bin);
        run_cmd.current_dir(&workspace_root);
        let (test_elapsed, pass_count) = execute_and_verify_suite("Linux", &mut run_cmd)?;

        let metrics = RunMetrics {
            lib_elapsed,
            suite_elapsed,
            test_elapsed,
            pass_count,
        };

        println!(
            "  [PASS] {:<32} ({:>3} 件) : lib {:.3} 秒 | suite {:.3} 秒 | test {:.3} 秒",
            "Linux",
            metrics.pass_count,
            metrics.lib_elapsed.as_secs_f64(),
            metrics.suite_elapsed.as_secs_f64(),
            metrics.test_elapsed.as_secs_f64()
        );
        Ok(())
    }
}

fn main() -> ExitCode {
    match host::run_all() {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("FAIL: {msg}");
            ExitCode::FAILURE
        }
    }
}
