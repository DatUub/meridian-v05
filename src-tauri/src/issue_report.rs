//! "Report Issue": builds a pre-filled GitHub "New issue" address from a failed run.
//!
//! Meridian sends nothing itself. It opens the address in the user's browser, and the user reads the
//! text there and decides whether to submit it. Names, secrets and the like are taken out first.

use regex::{Captures, Regex};
use serde::Deserialize;
use serde_json::{json, Value};
use std::process::Command;
use std::sync::LazyLock;
use tauri::Url;

const NEW_ISSUE: &str = "https://github.com/ERROR890/meridian/issues/new";
/// Longest address. GitHub refuses requests above about 8 KB.
const MAX_URL: usize = 7000;
const MAX_LOG_LINES: usize = 60;
const MAX_LINE_CHARS: usize = 300;

/// What the page knows about the run. Everything is optional: a report can also be made without a run.
#[derive(Default, Deserialize)]
#[serde(default)]
pub(crate) struct Report {
    /// Why the run failed. Empty when nothing failed.
    reason: String,
    build: String,
    scene: String,
    kit: String,
    log: Vec<String>,
}

struct System {
    windows: String,
    memory: String,
    rights: String,
}

struct Issue {
    url: String,
    /// The whole cleaned log, for the clipboard.
    log: String,
    /// True when the address holds only the end of the log.
    shortened: bool,
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Failure {
    Watchdog,
    LostEvents,
    NoFrames,
    Access,
    Other,
}

impl Failure {
    /// Reads the kind of failure from the reason, or else from the newest log line that names one.
    fn find(reason: &str, log: &[String]) -> Self {
        std::iter::once(reason)
            .chain(log.iter().rev().take(MAX_LOG_LINES).map(String::as_str))
            .find_map(Self::of_line)
            .unwrap_or(Self::Other)
    }

    fn of_line(line: &str) -> Option<Self> {
        static KINDS: LazyLock<[(Failure, Regex); 4]> = LazyLock::new(|| [
            (Failure::Watchdog, regex(r"(?i)stopped by the (memory )?watchdog|\bran (the PC )?out of memory|Run stopped: memory guard")),
            (Failure::LostEvents, regex(r"(?i)\bevents? (were |was )?lost\b|\blost \d+ (ETW )?events?\b")),
            (Failure::NoFrames, regex(r"(?i)\bno frame times\b|\b0 frame row|PresentMon recorded nothing")),
            (Failure::Access, regex(r"(?i)access is denied|os error 5\b|cannot write to")),
        ]);
        KINDS.iter().find(|(_, words)| words.is_match(line)).map(|(kind, _)| *kind)
    }

    fn labels(self) -> &'static str {
        match self {
            Self::Watchdog => "bug,watchdog",
            Self::LostEvents | Self::NoFrames => "bug,presentmon",
            Self::Access | Self::Other => "bug",
        }
    }
}

fn regex(pattern: &str) -> Regex { Regex::new(pattern).expect("fixed pattern") }

/// Takes out what could identify the user or give access to something. `names` are the account and
/// computer names of this PC, the longest first, because one can start with another.
fn clean(text: &str, names: &[String]) -> String { clean_words(text, &name_words(names)) }

/// One pattern for each name: the name as a word of its own.
fn name_words(names: &[String]) -> Vec<Regex> {
    names.iter().map(|name| regex(&format!(r"(?i)(^|[^\w<]){}($|[^\w>])", regex::escape(name)))).collect()
}

/// `clean` with the patterns of the names already made.
fn clean_words(text: &str, words: &[Regex]) -> String {
    static CONTROL: LazyLock<Regex> = LazyLock::new(|| regex(r"\x1b\[[0-9;?]*[A-Za-z]|[\x00-\x08\x0b-\x1f\x7f]"));
    // Also with forward or doubled slashes, as in JSON. A name with spaces ends at the next slash.
    static HOME: LazyLock<Regex> = LazyLock::new(|| regex(
        r#"(?i)([\\/](?:Users|Documents and Settings|home)[\\/]+)(?:[^\\/:*?"'<>|\r\n]+([\\/])|[^\\/\s:*?"'<>|,;)]+)"#));
    static SECRETS: LazyLock<Vec<(Regex, &str)>> = LazyLock::new(|| vec![
        (regex(r"(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\z)"), "<secret>"),
        (regex(r"(?i)https://(?:(?:ptb|canary)\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]+"), "<secret>"),
        (regex(r"\b(?:mfa\.[A-Za-z0-9_-]{84}|[A-Za-z0-9_-]{24,32}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,})\b"), "<secret>"),
        (regex(r"\b(?:gh[a-z]_|github_pat_|glpat-|sk-|xox[a-z]-|AKIA|ASIA|AIza)[A-Za-z0-9_-]{16,}"), "<secret>"),
        (regex(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_.-]+"), "<secret>"),
        (regex(r"(?i)\b(bearer|basic|bot)\s+[A-Za-z0-9+/_.=-]{8,}"), "$1 <secret>"),
        (regex(r#"(?i)([A-Z0-9_-]*(?:token|secret|passw(?:or)?d|api[_-]?key|webhook))(\s*[:=]\s*)"[^"\r\n]+""#), r#"$1$2"<secret>""#),
        (regex(r#"(?i)([A-Z0-9_-]*(?:token|secret|passw(?:or)?d|api[_-]?key|webhook))(\s*[:=]\s*)'[^'\r\n]+'"#), "$1$2'<secret>'"),
        (regex(r#"(?i)([A-Z0-9_-]*(?:token|secret|passw(?:or)?d|api[_-]?key|webhook))("?'?\s*[:=]\s*"?'?)[^\s"',;&}]+"#), "$1$2<secret>"),
        (regex(r"(?i)\b([a-z][a-z0-9+.-]*://)[^\s/@]+@"), "$1"),
        (regex(r"(?i)\b[A-Z0-9._%+-]+@[A-Z0-9-]+(?:\.[A-Z0-9-]+)*\.[A-Z]{2,}\b"), "<email>"),
        (regex(r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b"), "<mac>"),
        (regex(r"(?i)\b(?:[0-9a-f]{1,4}:){2,7}[0-9a-f]{0,4}::[0-9a-f:]{0,39}\b|\b(?:[0-9a-f]{1,4}:){4,7}[0-9a-f]{1,4}\b|\b(?:fe80|fc[0-9a-f]{2}|fd[0-9a-f]{2}|2[0-9a-f]{3})::[0-9a-f:]{1,39}\b"), "<ip>"),
        (regex(r"\bS-1-5-21(?:-\d+)+"), "<user>"),
    ]);
    static POSIX_PRIVATE: LazyLock<Regex> = LazyLock::new(|| regex(
        r#"(?i)(^|[\s"'(=:,\[])(/(?:root|mnt|run/media|media|tmp|var|opt)/[^\s"'<>|\r\n,;)]*)"#));
    static IPV4: LazyLock<Regex> = LazyLock::new(|| regex(
        r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[2-9]\d|1[0-9])\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d))\b"));
    static VERSION_PREFIX: LazyLock<Regex> = LazyLock::new(|| regex(
        r"(?i)(?:\b(?:version|ver|build|driver|windows|meridian|os|kernel|sdk|runtime|release)\s*[:=(]?\s*|\bv)$"));
    let text = CONTROL.replace_all(text, "");
    let mut text = HOME
        .replace_all(&text, |found: &Captures| {
            format!("{}<user>{}", &found[1], found.get(2).map_or("", |slash| slash.as_str()))
        })
        .into_owned();
    static PREFIX: LazyLock<Regex> = LazyLock::new(|| regex(
        r#"(?i)(?:[\\/]+[^\s"<>/\\,;]+)*[\\/]+(?:compatdata[\\/]+\d+[\\/]+pfx|\.wine|drive_c)(?:[\\/]+[^\s"<>/\\,;]*)*"#));
    text = PREFIX.replace_all(&text, "<prefix>").into_owned();
    text = POSIX_PRIVATE.replace_all(&text, "$1<path>").into_owned();
    for (pattern, instead) in SECRETS.iter() {
        text = pattern.replace_all(&text, *instead).into_owned();
    }
    let snapshot = text.clone();
    text = IPV4
        .replace_all(&snapshot, |found: &Captures| {
            let m = found.get(0).unwrap();
            let prefix = &snapshot[..m.start()];
            if VERSION_PREFIX.is_match(prefix) {
                m.as_str().to_string()
            } else {
                "<ip>".to_string()
            }
        })
        .into_owned();
    for word in words {
        // Twice, because two names next to each other share the character between them.
        for _ in 0..2 { text = word.replace_all(&text, "$1<user>$2").into_owned(); }
    }
    text
}

/// `text` as it may go into a file that users share.
pub(crate) fn clean_copy(text: &str) -> String {
    // The patterns are made once. They were made again for every text: each file of a ZIP, and each string in an
    // answer of the command line, which can be thousands.
    static WORDS: LazyLock<Vec<Regex>> = LazyLock::new(|| name_words(&private_names()));
    clean_words(text, &WORDS)
}

/// The names `clean` must take out. Names that say nothing about a person stay, or logs get hard to read.
fn private_names() -> Vec<String> {
    const COMMON: [&str; 8] = ["admin", "administrator", "user", "owner", "default", "public", "guest", "system"];
    let last = |text: &str| text.rsplit(['\\', '/']).next().unwrap_or("").trim().to_string();
    let mut names: Vec<String> = ["USERNAME", "USERPROFILE", "COMPUTERNAME", "USER", "LOGNAME", "HOME", "HOSTNAME"]
        .iter()
        .filter_map(|key| std::env::var(key).ok())
        .chain(cfg!(target_os = "linux").then(|| std::fs::read_to_string("/etc/hostname").ok()).flatten())
        .chain(crate::session_user::behind_elevation().map(|user| user.account.clone()))
        .map(|value| last(&value))
        .filter(|name| name.chars().count() >= 3 && !COMMON.contains(&name.to_lowercase().as_str()))
        .collect();
    names.sort_by_key(|name| std::cmp::Reverse(name.len()));
    names.dedup();
    names
}

/// One line of at most `max` characters.
fn clip(text: &str, max: usize) -> String {
    let line = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if line.chars().count() <= max { return line; }
    line.chars().take(max.saturating_sub(3)).collect::<String>() + "..."
}

/// "Exit 1" says little, so the last STOP or error line of the log stands in for it.
fn plain_reason(reason: &str, log: &[String]) -> String {
    static EXIT: LazyLock<Regex> = LazyLock::new(|| regex(r"(?i)^\s*exit (code )?-?\d+\.?\s*$"));
    static STOP: LazyLock<Regex> = LazyLock::new(|| regex(r"\bSTOP: |STOPPED BY |(?i:\berror\b|\bexception\b)"));
    static PREFIX: LazyLock<Regex> = LazyLock::new(|| regex(r"^(?:\[\d\d:\d\d:\d\d\] )?(?:\[stderr\] )?\s*"));
    if !EXIT.is_match(reason) { return reason.to_string(); }
    log.iter().rev().take(MAX_LOG_LINES)
        .find(|line| STOP.is_match(line) && !line.contains("[run:"))
        .map_or_else(|| reason.to_string(), |line| PREFIX.replace(line, "").into_owned())
}

fn title(report: &Report, reason: &str, failure: Failure) -> String {
    if reason.trim().is_empty() { return "[Bug] ".to_string(); }
    let what = [&report.scene, &report.build].into_iter().find(|text| !text.is_empty()).map_or("Run", String::as_str);
    let how = match failure {
        Failure::Watchdog => "stopped by memory watchdog".to_string(),
        Failure::LostEvents => "failed: PresentMon ETW events lost".to_string(),
        Failure::NoFrames => "failed: PresentMon recorded no frames".to_string(),
        Failure::Access => "failed: access denied".to_string(),
        Failure::Other => format!("failed: {}", clip(reason, 90)),
    };
    format!("[Bug] {what} {how}")
}

/// The build with its console, such as `funk-larp-06098d-ss`, when the log names that one.
fn build_with_console(build: &str, log: &[String]) -> String {
    let console = regex(&format!(r"{}-(?:ss|sx)\b", regex::escape(build)));
    log.iter().rev()
        .find_map(|line| console.find(line))
        .filter(|_| !build.is_empty())
        .map_or_else(|| build.to_string(), |found| found.as_str().to_string())
}

fn body(report: &Report, reason: &str, system: &System, shown: &[String], total: usize) -> String {
    let kit = match crate::normalize_kit(&report.kit).as_str() {
        "freecam" => "Freecam",
        _ => crate::KIT_LABEL,
    };
    let mut text = String::from("**What happened?**\n\n<!-- What did you do, and what did you expect? -->\n\n### Details\n\n");
    let error = if reason.trim().is_empty() { String::new() } else { format!("`{}`", clip(reason, 160).replace('`', "'")) };
    for (name, value) in [
        ("Meridian", concat!("v", env!("CARGO_PKG_VERSION"))),
        ("Kit", kit),
        ("Build", &report.build),
        ("Scene", &report.scene),
        ("Error", &error),
        ("Windows", &system.windows),
        ("RAM", &system.memory),
        ("Rights", &system.rights),
    ] {
        if !value.is_empty() { text += &format!("- {name}: {value}\n"); }
    }
    if total == 0 { return text; }
    text += &if shown.len() < total {
        format!("\n### Log (last {} of {} lines)\n\n<!-- Meridian copied the full log. Paste it below if it helps. -->\n", shown.len(), total)
    } else {
        "\n### Log\n".to_string()
    };
    text + "\n```text\n" + &shown.join("\n") + "\n```\n"
}

fn build_issue(report: Report, system: &System, names: &[String]) -> Issue {
    // One text, so a secret that spans lines is found too.
    let log = clean(&report.log.join("\n"), names);
    let lines: Vec<String> = log.lines().map(str::to_string).collect();
    let reason = plain_reason(&clean(&report.reason, names), &lines);
    let report = Report {
        scene: clip(&clean(&report.scene, names), 50),
        build: clip(&build_with_console(&clean(&report.build, names), &lines), 80),
        ..report
    };
    let failure = if reason.trim().is_empty() { Failure::Other } else { Failure::find(&reason, &lines) };
    let title = title(&report, &reason, failure);
    let mut cut = false;
    let mut shown: Vec<String> = lines[lines.len().saturating_sub(MAX_LOG_LINES)..].iter()
        .map(|line| {
            let long = line.chars().count() > MAX_LINE_CHARS;
            cut |= long;
            let line = if long { line.chars().take(MAX_LINE_CHARS).collect::<String>() + "..." } else { line.clone() };
            line.replace("```", "'''")
        })
        .collect();
    loop {
        let url = Url::parse_with_params(NEW_ISSUE, [
            ("title", title.as_str()),
            ("labels", failure.labels()),
            ("body", &body(&report, &reason, system, &shown, lines.len())),
        ]).expect("fixed address");
        if url.as_str().len() <= MAX_URL || shown.is_empty() {
            return Issue { url: url.into(), shortened: cut || shown.len() < lines.len(), log };
        }
        shown.remove(0);
    }
}

fn quiet_output(program: &str, args: &[&str]) -> String {
    crate::no_window(Command::new(program).args(args).stdin(std::process::Stdio::null()))
        .output()
        .map(|out| String::from_utf8_lossy(&out.stdout).into_owned())
        .unwrap_or_default()
}

/// "Windows 11 (10.0.26200.1234)" from the output of `ver`, which is translated around the number.
fn windows_name(ver: &str) -> String {
    let Some(version) = regex(r"\d+\.\d+\.(\d+)(?:\.\d+)?").captures(ver) else { return "unknown".to_string() };
    let release = if version[1].parse::<u32>().unwrap_or(0) >= 22000 { "Windows 11" } else { "Windows 10 or older" };
    format!("{release} ({})", &version[0])
}

/// From `whoami /groups`: the ids are the same in every language, the names are not.
fn rights(groups: &str) -> &'static str {
    let has = |sid: &str| groups.split(|c: char| c.is_whitespace() || c == ',' || c == '"').any(|word| word == sid);
    const HIGH_INTEGRITY: &str = "S-1-16-12288";
    const SYSTEM_INTEGRITY: &str = "S-1-16-16384";
    const PERFORMANCE_LOG_USERS: &str = "S-1-5-32-559";
    if has(HIGH_INTEGRITY) || has(SYSTEM_INTEGRITY) { return "Administrator"; }
    if has(PERFORMANCE_LOG_USERS) { return "Performance Log Users"; }
    if groups.trim().is_empty() { "unknown" } else { "Standard" }
}

fn system() -> System {
    let gb = |mb: u64| mb as f64 / 1024.0;
    System {
        windows: windows_name(&quiet_output(&crate::hw_meta::system_binary("cmd.exe").to_string_lossy(), &["/d", "/c", "ver"])),
        memory: crate::memguard::ram_mb().map_or_else(|| "unknown".to_string(), |(total, free)| {
            format!("{:.1} GB, {:.1} GB free when reported", gb(total), gb(free))
        }),
        rights: rights(&quiet_output(&crate::hw_meta::system_binary("whoami.exe").to_string_lossy(), &["/groups", "/fo", "csv", "/nh"])).to_string(),
    }
}

/// Fail-closed check ensuring no high-risk secret or unredacted home/POSIX path survives scrubbing.
pub(crate) fn verify_scrubbed(text: &str) -> Result<(), &'static str> {
    static LEFTOVERS: LazyLock<Vec<(&'static str, Regex)>> = LazyLock::new(|| vec![
        ("private key", regex(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
        ("discord webhook", regex(r"(?i)discord(?:app)?\.com/api/webhooks/\d+/")),
        ("discord token", regex(r"\b(?:mfa\.[A-Za-z0-9_-]{84}|[A-Za-z0-9_-]{24,32}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,})\b")),
        ("api token", regex(r"\b(?:gh[a-z]_|github_pat_|glpat-|sk-|xox[a-z]-|AKIA|ASIA|AIza)[A-Za-z0-9_-]{16,}")),
    ]);
    static HOME_RAW: LazyLock<Regex> = LazyLock::new(|| regex(r"(?i)/home/([^\s/]+)"));
    static WIN_HOME_RAW: LazyLock<Regex> = LazyLock::new(|| regex(
        r#"(?i)[\\/](?:Users|Documents and Settings)[\\/]+([^\\/\s:*?"'<>|,;)]+)"#));
    static POSIX_RAW: LazyLock<Regex> = LazyLock::new(|| regex(
        r#"(?i)(?:^|[\s"'(=:,\[])/(?:root|mnt|run/media|media|tmp|var|opt)/[^\s"'<>|\r\n,;)]+"#));
    for (kind, re) in LEFTOVERS.iter() {
        if re.is_match(text) {
            return Err(kind);
        }
    }
    if HOME_RAW.captures_iter(text).any(|c| !c[1].eq_ignore_ascii_case("<user>")) {
        return Err("home path");
    }
    if WIN_HOME_RAW.captures_iter(text).any(|c| !c[1].eq_ignore_ascii_case("<user>")) {
        return Err("user path");
    }
    if POSIX_RAW.is_match(text) {
        return Err("posix path");
    }
    Ok(())
}

fn verify_issue(issue: &Issue) -> Result<(), &'static str> {
    verify_scrubbed(&issue.log)?;
    verify_scrubbed(&issue.url)?;
    if let Ok(parsed) = Url::parse(&issue.url) {
        for (_, value) in parsed.query_pairs() {
            verify_scrubbed(&value)?;
        }
    }
    Ok(())
}

/// The address and the full cleaned log. Opens nothing yet: the page copies the log first, while it still has the focus.
#[tauri::command]
pub(crate) async fn prepare_issue_report(report: Report) -> Result<Value, String> {
    tokio::task::spawn_blocking(move || {
        let issue = build_issue(report, &system(), &private_names());
        verify_issue(&issue).map_err(|kind| format!("Refusing to share report: unredacted {kind} remained."))?;
        Ok(json!({"url": issue.url, "log": issue.log, "shortened": issue.shortened}))
    }).await.map_err(|err| err.to_string())?
}

fn is_issue_page(url: &str) -> bool {
    url.len() <= MAX_URL && url.strip_prefix(NEW_ISSUE).is_some_and(|rest| rest.starts_with('?'))
}

#[tauri::command]
pub(crate) fn open_issue_page(url: String) -> Result<(), String> {
    if !is_issue_page(&url) { return Err("Not a Meridian issue page.".to_string()); }
    tauri_plugin_opener::open_url(url, None::<&str>).map_err(|err| format!("Could not open the browser: {err}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn issue(report: Report) -> (Issue, HashMap<String, String>) {
        let system = System { windows: "Windows 11 (10.0.26200.1)".into(), memory: "31.8 GB, 4.2 GB free when reported".into(), rights: "Standard".into() };
        let issue = build_issue(report, &system, &["JANE-PC".to_string(), "jane".to_string()]);
        let fields = Url::parse(&issue.url).unwrap().query_pairs().into_owned().collect();
        (issue, fields)
    }

    fn failed(reason: &str, log: &[&str]) -> Report {
        Report { reason: reason.into(), build: "funk-larp-06098d".into(), scene: "prologue-warm".into(), kit: "Activity Kit".into(),
            log: log.iter().map(|line| line.to_string()).collect() }
    }

    #[test]
    fn a_failed_run_fills_in_the_whole_issue() {
        let (issue, fields) = issue(failed("Exit 1", &[
            "[12:00:01] results: D:\\bench\\results\\funk-larp-06098d-ss",
            "[12:00:02] a & b = 100% #1 + \u{e9} ?x=y",
            "[12:00:03] [stderr] STOP: no frame times for pass 'prologue-warm': Windows lost 1103201 events before PresentMon could read them.",
            "[12:00:04] [run:status] {\"state\":\"FINISHED\",\"code\":1}",
        ]));
        assert!(issue.url.starts_with("https://github.com/ERROR890/meridian/issues/new?title="));
        assert!(issue.url.bytes().all(|byte| byte.is_ascii_graphic()), "{}", issue.url);
        assert_eq!(fields.len(), 3, "text from the log must not add fields");
        assert_eq!(fields["title"], "[Bug] prologue-warm failed: PresentMon ETW events lost");
        assert_eq!(fields["labels"], "bug,presentmon");
        for part in [
            concat!("- Meridian: v", env!("CARGO_PKG_VERSION"), "\n"), "- Kit: Activity Kit\n", "- Build: funk-larp-06098d-ss\n",
            "- Scene: prologue-warm\n", "- Error: `STOP: no frame times", "- Windows: Windows 11 (10.0.26200.1)\n", "- RAM: 31.8 GB", "- Rights: Standard\n",
            "a & b = 100% #1 + \u{e9} ?x=y\n",
        ] {
            assert!(fields["body"].contains(part), "{part}: {}", fields["body"]);
        }
        assert!(!issue.shortened);
        assert!(is_issue_page(&issue.url));
    }

    #[test]
    fn title_and_labels_name_the_failure() {
        for (reason, title, labels) in [
            ("Run stopped: memory guard. Free RAM 412 MB, under 500 MB.", "[Bug] prologue-warm stopped by memory watchdog", "bug,watchdog"),
            ("PresentMon recorded nothing.", "[Bug] prologue-warm failed: PresentMon recorded no frames", "bug,presentmon"),
            ("STOP: cannot write to D:\\kit (needed for results): Access is denied. (os error 5)", "[Bug] prologue-warm failed: access denied", "bug"),
            ("The driver\n went away", "[Bug] prologue-warm failed: The driver went away", "bug"),
        ] {
            let (_, fields) = issue(failed(reason, &["memory watchdog running", "PresentMon 2.6.1"]));
            assert_eq!((fields["title"].as_str(), fields["labels"].as_str()), (title, labels));
        }
        let (_, from_log) = issue(failed("Exit 1", &["  prologue STOPPED BY THE MEMORY WATCHDOG: free RAM 300 MB", "done"]));
        assert_eq!(from_log["labels"], "bug,watchdog");
    }

    #[test]
    fn a_report_without_a_run_works() {
        let (issue, fields) = issue(Report::default());
        assert_eq!(fields["title"], "[Bug] ");
        assert_eq!(fields["labels"], "bug");
        assert!(!fields["body"].contains("### Log") && !fields["body"].contains("- Error"));
        assert_eq!(issue.log, "");
    }

    #[test]
    fn the_address_stays_short_and_the_copied_log_stays_whole() {
        let line = r#"[12:00:00] C:\Users\jane\x "quoted" <b> & 50% + more"#;
        let long: Vec<String> = (0..5000).map(|n| format!("{line} {n}")).collect();
        let wide = "\u{1f600}".repeat(5000);
        for (text, log) in [
            ("Exit 1".to_string(), long.clone()),
            (wide.clone(), vec![wide.clone(); 200]),
            ("x".repeat(9000), vec!["y".repeat(100_000)]),
        ] {
            let lines = log.len();
            let (issue, fields) = issue(Report { reason: text, build: wide.clone(), scene: wide.clone(), kit: String::new(), log });
            assert!(issue.url.len() <= MAX_URL, "{}", issue.url.len());
            assert!(issue.shortened);
            assert_eq!(issue.log.lines().count(), lines);
            assert!(fields["body"].ends_with("\n```\n"));
        }
        let (_, fields) = issue(Report { reason: "Exit 1".into(), log: long, ..Report::default() });
        assert!(fields["body"].contains("more 4999\n"), "the end of the log is kept");
        assert!(fields["body"].contains("of 5000 lines)"));
    }

    #[test]
    fn a_log_cannot_leave_its_code_block() {
        let (_, fields) = issue(failed("a `b`", &["```", "@someone"]));
        assert_eq!(fields["body"].matches("```").count(), 2);
        assert!(fields["body"].contains("- Error: `a 'b'`\n"));
    }

    #[test]
    fn names_and_secrets_are_taken_out() {
        let names = ["JANE-PC".to_string(), "jane".to_string()];
        for (text, expected) in [
            (r"C:\Users\bob\AppData\x.log", r"C:\Users\<user>\AppData\x.log"),
            (r"C:\Users\Bob Smith\x", r"C:\Users\<user>\x"),
            (r"\\?\d:\users\bob\x", r"\\?\d:\users\<user>\x"),
            (r#"{"zip":"C:\\Users\\bob\\a.zip"}"#, r#"{"zip":"C:\\Users\\<user>\\a.zip"}"#),
            ("C:/Users/bob/x and /c/Users/bob/y", "C:/Users/<user>/x and /c/Users/<user>/y"),
            (r"cannot write to C:\Users\bob (needed for x)", r"cannot write to C:\Users\<user> (needed for x)"),
            (r"D:\jane\game.exe on JANE-PC\Jane", r"D:\<user>\game.exe on <user>\<user>"),
            ("janet and D:\\Game\\game.exe", "janet and D:\\Game\\game.exe"),
            ("mail bob@example.com", "mail <email>"),
            ("https://bob:pw@example.com/x", "https://example.com/x"),
            ("API_TOKEN=abc123 next", "API_TOKEN=<secret> next"),
            (r#""password": "hunter2","#, r#""password": "<secret>","#),
            ("Authorization: Bearer abcdefgh12345", "Authorization: Bearer <secret>"),
            ("sid S-1-5-21-11-22-33-1001", "sid <user>"),
            ("\u{1b}[31mred\u{1b}[0m\ttab", "red\ttab"),
            ("PresentMon 2.6.1, 1103201 ETW events were lost.", "PresentMon 2.6.1, 1103201 ETW events were lost."),
        ] {
            assert_eq!(clean(text, &names), expected);
        }
        let token = format!("ghp{}{}", "_", "a1".repeat(18));
        assert_eq!(clean(&format!("x {token} y"), &names), "x <secret> y");

        let (issue, fields) = issue(failed(r"cannot write to C:\Users\bob\kit (needed for x)", &[r"C:\Users\bob\a", &token]));
        for text in [&issue.log, &fields["body"], &fields["title"]] {
            assert!(!text.contains("bob") && !text.contains(&token), "{text}");
        }
    }

    #[test]
    fn system_details_are_read_in_every_language() {
        assert_eq!(windows_name("\r\nMicrosoft Windows [Versi\u{f3}n 10.0.26200.1234]\r\n"), "Windows 11 (10.0.26200.1234)");
        assert_eq!(windows_name(""), "unknown");
        assert_eq!(rights(r#""Mandatory Label\High","Label","S-1-16-12288","""#), "Administrator");
        assert_eq!(rights(r#""X","Alias","S-1-5-32-559","on""Y","Alias","S-1-5-32-5590","on""#), "Performance Log Users");
        assert_eq!(rights(r#""Y","Alias","S-1-5-32-545","on""#), "Standard");
        #[cfg(windows)]
        {
            let system = system();
            assert!(system.windows.starts_with("Windows 1") && system.memory.contains("GB free") && system.rights != "unknown",
                "{} / {} / {}", system.windows, system.memory, system.rights);
        }
    }

    #[test]
    fn a_copy_is_cleaned_with_the_names_of_this_pc() {
        let names = private_names();
        let text = format!("made by {} on {}, token=abc123", names.first().cloned().unwrap_or_default(), names.last().cloned().unwrap_or_default());
        assert_eq!(clean_copy(&text), clean(&text, &names));
        assert!(clean_copy(&text).ends_with("token=<secret>"));
    }

    #[test]
    fn only_the_issue_page_can_be_opened() {
        for url in ["https://example.com/", "https://github.com/ERROR890/meridian/issues/newer?x", "file:///C:/Windows/System32/cmd.exe", ""] {
            assert!(!is_issue_page(url), "{url}");
        }
    }
}

#[test]
fn linux_identity_and_prefix_are_private() {
    let text = clean("/home/jane/file alice myhost /games/compatdata/42/pfx/drive_c/private", &["alice".into(), "myhost".into()]);
    for secret in ["jane", "alice", "myhost", "private"] { assert!(!text.contains(secret), "{text}"); }
    let windows_prefix = clean(r"C:\Users\bob\SteamLibrary\steamapps\compatdata\42\pfx\drive_c\private", &[]);
    assert!(!windows_prefix.contains("bob") && !windows_prefix.contains("SteamLibrary") && !windows_prefix.contains("compatdata") && !windows_prefix.contains("private"), "{windows_prefix}");
    let json_prefix = clean(r#"{"path":"C:\\Users\\bob\\SteamLibrary\\steamapps\\compatdata\\42\\pfx\\drive_c\\private"}"#, &[]);
    assert!(!json_prefix.contains("bob") && !json_prefix.contains("SteamLibrary") && !json_prefix.contains("compatdata") && !json_prefix.contains("private"), "{json_prefix}");
    let extra = clean("https://discord.com/api/webhooks/123456/AbCdEfGhIjKlMnOp mac=AA:BB:CC:DD:EE:FF {\"webhook\":\"secretval\"}", &[]);
    assert!(!extra.contains("AbCdEfGhIjKlMnOp") && !extra.contains("AA:BB:CC:DD:EE:FF") && !extra.contains("secretval"), "{extra}");
    let net_and_tokens = clean(
        "ip=192.168.1.42 v6=fe80::1a2b:3c4d full6=2001:0db8:85a3:0000:0000:8a2e:0370:7334 \
         tok=MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0.AbCdEf.GhIjKlMnOpQrStUvWxYz0123456789 \
         password=\"my secret with spaces\" build=1.0.2.1 driver=32.0.16.2140 time=12:34:56",
        &[],
    );
    assert!(!net_and_tokens.contains("192.168.1.42"), "{net_and_tokens}");
    assert!(!net_and_tokens.contains("fe80::1a2b:3c4d"), "{net_and_tokens}");
    assert!(!net_and_tokens.contains("8a2e:0370:7334"), "{net_and_tokens}");
    assert!(!net_and_tokens.contains("GhIjKlMnOpQrStUvWxYz0123456789"), "{net_and_tokens}");
    assert!(!net_and_tokens.contains("my secret with spaces"), "{net_and_tokens}");
    assert!(net_and_tokens.contains("build=1.0.2.1"), "normal version preserved: {net_and_tokens}");
    assert!(net_and_tokens.contains("driver=32.0.16.2140"), "driver version preserved: {net_and_tokens}");
    assert!(net_and_tokens.contains("time=12:34:56"), "timestamp preserved: {net_and_tokens}");
    let versions = clean("Windows 10.0.19045.1 version=10.0.190.1 build=10.0.226.1 v10.0.1.2 host=10.0.0.5", &[]);
    assert!(versions.contains("10.0.19045.1"), "{versions}");
    assert!(versions.contains("version=10.0.190.1"), "{versions}");
    assert!(versions.contains("build=10.0.226.1"), "{versions}");
    assert!(versions.contains("v10.0.1.2"), "{versions}");
    assert!(!versions.contains("10.0.0.5"), "{versions}");
    let posix = clean("/root/.ssh/id /mnt/alice/game /media/bob/disk /run/media/bob/drive /tmp/a.log /var/log/x /opt/app", &[]);
    for leaked in ["/root/", "/mnt/", "/media/", "/run/media/", "/tmp/", "/var/", "/opt/", "alice", "bob"] {
        assert!(!posix.contains(leaked), "leaked {leaked} in {posix}");
    }
    assert!(verify_scrubbed(&posix).is_ok());
    assert!(verify_scrubbed(&net_and_tokens).is_ok());
    assert!(verify_scrubbed("raw /home/jane/file").is_err());
    assert!(verify_scrubbed("raw /mnt/alice/game").is_err());
    assert!(verify_scrubbed("raw /root/secret").is_err());
    assert!(verify_scrubbed("raw /tmp/run.log").is_err());
    assert!(verify_scrubbed(r"raw C:\Users\jane\file").is_err());
    assert!(verify_scrubbed(concat!("-----BEGIN ", "PRIVATE KEY-----")).is_err());
    let unredacted_issue = Issue {
        url: Url::parse_with_params(NEW_ISSUE, [("title", "failed in /mnt/alice/game"), ("body", "ok")]).unwrap().into(),
        log: "clean log".into(),
        shortened: false,
    };
    assert!(verify_issue(&unredacted_issue).is_err());
}
