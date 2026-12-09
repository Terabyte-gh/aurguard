mod auditor;

use std::env;
use std::io::IsTerminal;
use std::path::PathBuf;
use std::process::ExitCode;

use auditor::{AuditReport, Finding, Severity, audit_target};

const VERSION: &str = env!("CARGO_PKG_VERSION");

struct Cli {
    target: PathBuf,
    strict: bool,
    json: bool,
    no_color: bool,
}

fn print_help() {
    println!(
        "aurguard {VERSION} — Offline static security auditor for Arch Linux PKGBUILD & .install files

USAGE:
    aurguard [OPTIONS] [PATH]

ARGS:
    [PATH]          Path to a PKGBUILD file or directory containing one (default: current directory)

OPTIONS:
    -s, --strict    Exit with code 2 on any finding (including LOW/MEDIUM)
        --json      Output audit report as JSON
        --no-color  Disable ANSI color output
    -h, --help      Print help information
    -V, --version   Print version information

EXIT CODES:
    0   Clean (no findings)
    1   Warnings only (LOW / MEDIUM findings)
    2   Dangerous findings detected (HIGH / CRITICAL, or any finding with --strict)
    3   Invalid usage or missing PKGBUILD"
    );
}

fn parse_args() -> Result<Option<Cli>, String> {
    let mut cli = Cli {
        target: PathBuf::from("."),
        strict: false,
        json: false,
        no_color: env::var_os("NO_COLOR").is_some() || !std::io::stdout().is_terminal(),
    };

    let mut positional = false;
    for arg in env::args().skip(1) {
        match arg.as_str() {
            "-h" | "--help" => {
                print_help();
                return Ok(None);
            }
            "-V" | "--version" => {
                println!("aurguard {VERSION}");
                return Ok(None);
            }
            "-s" | "--strict" => cli.strict = true,
            "--json" => cli.json = true,
            "--no-color" => cli.no_color = true,
            s if s.starts_with('-') => {
                return Err(format!("Unknown option: '{s}'. Use --help for usage."));
            }
            p => {
                if positional {
                    return Err(format!("Unexpected extra argument: '{p}'"));
                }
                cli.target = PathBuf::from(p);
                positional = true;
            }
        }
    }

    Ok(Some(cli))
}

fn badge(sev: Severity, color: bool) -> String {
    if !color {
        return format!("[{}]", sev.as_str());
    }
    let code = match sev {
        Severity::Critical => "\x1b[1;37;41m",
        Severity::High => "\x1b[1;31m",
        Severity::Medium => "\x1b[1;33m",
        Severity::Low => "\x1b[1;36m",
    };
    format!("{code}[{}]\x1b[0m", sev.as_str())
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn print_json(report: &AuditReport) {
    println!("{{");
    match &report.pkgname {
        Some(n) => println!("  \"pkgname\": \"{}\",", json_escape(n)),
        None => println!("  \"pkgname\": null,"),
    }
    let files: Vec<String> = report
        .audited_files
        .iter()
        .map(|f| format!("\"{}\"", json_escape(f)))
        .collect();
    println!("  \"audited_files\": [{}],", files.join(", "));
    println!("  \"findings\": [");
    for (i, f) in report.findings.iter().enumerate() {
        let comma = if i + 1 < report.findings.len() { "," } else { "" };
        let line_val = f
            .line
            .map(|n| n.to_string())
            .unwrap_or_else(|| "null".to_string());
        let snip = match &f.snippet {
            Some(s) => format!("\"{}\"", json_escape(s)),
            None => "null".to_string(),
        };
        println!(
            "    {{\"severity\": \"{}\", \"rule_id\": \"{}\", \"file\": \"{}\", \"line\": {}, \"message\": \"{}\", \"snippet\": {}}}{}",
            f.severity.as_str(),
            f.rule_id,
            json_escape(&f.file),
            line_val,
            json_escape(&f.message),
            snip,
            comma
        );
    }
    println!("  ]");
    println!("}}");
}

fn print_human(report: &AuditReport, color: bool) {
    let bold = if color { "\x1b[1m" } else { "" };
    let dim = if color { "\x1b[2m" } else { "" };
    let green = if color { "\x1b[1;32m" } else { "" };
    let reset = if color { "\x1b[0m" } else { "" };

    let pkg = report.pkgname.as_deref().unwrap_or("unknown");
    println!(
        "{bold}aurguard{reset} audited {bold}{pkg}{reset} ({})",
        report.audited_files.join(", ")
    );

    if report.findings.is_empty() {
        println!("{green}[CLEAN]{reset} No suspicious PKGBUILD or .install patterns detected.");
        return;
    }

    println!();
    for f in &report.findings {
        print_finding(f, color);
    }

    let crit = count(&report.findings, Severity::Critical);
    let high = count(&report.findings, Severity::High);
    let med = count(&report.findings, Severity::Medium);
    let low = count(&report.findings, Severity::Low);
    println!();
    println!(
        "{dim}Summary:{reset} {crit} critical, {high} high, {med} medium, {low} low ({} total)",
        report.findings.len()
    );
}

fn print_finding(f: &Finding, color: bool) {
    let dim = if color { "\x1b[2m" } else { "" };
    let reset = if color { "\x1b[0m" } else { "" };
    let loc = match f.line {
        Some(n) => format!("{}:{}", f.file, n),
        None => f.file.clone(),
    };
    println!("{} {} {dim}({}){reset}", badge(f.severity, color), loc, f.rule_id);
    println!("  {}", f.message);
    if let Some(snip) = &f.snippet {
        println!("  {dim}> {snip}{reset}");
    }
}

fn count(findings: &[Finding], sev: Severity) -> usize {
    findings.iter().filter(|f| f.severity == sev).count()
}

fn main() -> ExitCode {
    let cli = match parse_args() {
        Ok(Some(c)) => c,
        Ok(None) => return ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("Error: {msg}");
            return ExitCode::from(3);
        }
    };

    let report = match audit_target(&cli.target) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("Error: {e}");
            return ExitCode::from(3);
        }
    };

    if cli.json {
        print_json(&report);
    } else {
        print_human(&report, !cli.no_color);
    }

    if report.findings.is_empty() {
        return ExitCode::SUCCESS;
    }

    let has_danger = report
        .findings
        .iter()
        .any(|f| matches!(f.severity, Severity::High | Severity::Critical));

    if has_danger || cli.strict {
        ExitCode::from(2)
    } else {
        ExitCode::from(1)
    }
}
