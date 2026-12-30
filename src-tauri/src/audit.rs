// SPDX-License-Identifier: GPL-3.0-or-later
// Adapted from DatUub/activity-workbench (GPL-3.0-or-later) and modified by
// Meridian contributors (2026-12-22–2026-12-30). See CREDITS.md.

//! Objective log inspection, crash classification, single-line `key=value` receipt
//! parsing, and raw vs. generated frame counters for benchmark runs.
//!
//! Gate Rubric v3 (G0–G6) verdicts are intentionally not scored or enforced here;
//! Meridian reports objective measurement validity and receipt metadata only.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;
use std::sync::OnceLock;

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// One pattern row from the kit's cuts file (kept for backwards-compatible parsing).
#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct Cut {
    pub pattern: String,
    pub what: String,
}

/// Informational note or observation extracted from a run log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub what: String,
    pub evidence: String,
}

/// Parsed single-line `key=value` receipt fields emitted by a build.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KvReceipt {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub internal: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upscaler: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scale_override: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shader_math_lowered: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub native_f16: Option<bool>,
}

/// Everything needed to inspect a run's logs and produce an objective receipt.
#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct Input<'a> {
    /// First (warm-up) pass log; may be empty.
    pub cold_log: &'a str,
    /// Measured pass log.
    pub measured_log: &'a str,
    /// The console the run was started as, "series-s" or "series-x".
    pub console: &'a str,
    /// Expected console values (kit key = expected value).
    pub expect: &'a BTreeMap<String, String>,
    /// Legacy shortcut patterns (unused for gate scoring; kept for call-site compatibility).
    pub cuts: &'a [Cut],
    /// Effective FPS cap the run was launched with.
    pub fps_cap: u32,
    /// Frames captured in the measured pass.
    pub frames: u64,
    /// Whether the cold shader cache was wiped; None: not known.
    pub cold_cache_wiped: Option<bool>,
    /// What the run declared about frame generation; None: not known.
    pub frame_generation_off: Option<bool>,
    /// Whether the measured pass ran to completion.
    pub completed: bool,
}

/// Draws and dispatches that a build left out in one flight, as its own counter says at the end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SkippedDraws {
    pub skipped: u64,
    /// Those of `skipped` whose shaders were not ready in time.
    pub not_ready: u64,
    pub draws: u64,
    pub dispatches: u64,
}

/// Where QFV's list of reasons counts the pipelines that were not ready.
const SKIPPED_NOT_READY: usize = 10;

impl SkippedDraws {
    fn read(r: &Res, log: &str) -> Option<SkippedDraws> {
        let caps = r.skipped_draws.captures_iter(log).last()?;
        let reasons: Vec<u64> = caps[3].split(',').filter_map(|n| n.trim().parse().ok()).collect();
        Some(SkippedDraws {
            skipped: reasons.iter().sum(),
            not_ready: reasons.get(SKIPPED_NOT_READY).copied().unwrap_or(0),
            draws: caps[2].parse().ok()?,
            dispatches: caps[1].parse().ok()?,
        })
    }

    fn text(&self) -> String {
        let why = match (self.skipped, self.not_ready) {
            (0, _) => String::new(),
            (all, late) if all == late => " (their shaders were not ready in time)".to_string(),
            (_, late) => format!(" ({late} of them because their shaders were not ready in time)"),
        };
        format!(
            "{} left out{why}, of {} draws and {} dispatches",
            self.skipped, self.draws, self.dispatches
        )
    }

    fn to_json(self) -> Value {
        json!({"skipped": self.skipped, "notReady": self.not_ready, "draws": self.draws, "dispatches": self.dispatches})
    }
}

/// Objective measurement and metadata summary of a run (no G0–G6 gate verdicts).
#[derive(Debug, Clone)]
pub struct Audit {
    pub valid: bool,
    pub completed: bool,
    pub console: String,
    pub frames: u64,
    pub sdk_presented_frames: Option<u64>,
    pub generated_frames: Option<u64>,
    pub frame_generation_active: Option<bool>,
    pub kv_receipt: Option<KvReceipt>,
    pub readback: BTreeMap<String, String>,
    pub readbacks: usize,
    pub notes: Vec<String>,
    pub findings: Vec<Finding>,
    pub skipped_draws: [Option<SkippedDraws>; 2],
}

/// A crash culprit named for a person.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Crash {
    pub code: String,
    pub title: String,
    pub advice: String,
}

/// Remove ANSI escape sequences (CSI, OSC and single-character escapes).
pub fn strip_ansi(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut it = text.chars().peekable();
    while let Some(c) = it.next() {
        if c != '\u{1b}' {
            out.push(c);
            continue;
        }
        match it.next() {
            Some('[') => {
                for cc in it.by_ref() {
                    if ('\u{40}'..='\u{7e}').contains(&cc) {
                        break;
                    }
                }
            }
            Some(']') => {
                while let Some(&cc) = it.peek() {
                    it.next();
                    if cc == '\u{07}' {
                        break;
                    }
                    if cc == '\u{1b}' {
                        if it.peek() == Some(&'\\') {
                            it.next();
                        }
                        break;
                    }
                }
            }
            Some(_) => {}
            None => {}
        }
    }
    out
}

/// Read the last `max_bytes` of a log file. The result always starts at a line
/// start, decodes UTF-16 with a BOM, and keeps invalid UTF-8 as replacement
/// characters instead of failing.
pub fn read_log_tail(path: &Path, max_bytes: u64) -> io::Result<String> {
    let mut file = File::open(path)?;
    let len = file.metadata()?.len();
    let mut head = [0u8; 2];
    let mut got = 0usize;
    file.seek(SeekFrom::Start(0))?;
    while got < 2 {
        let n = file.read(&mut head[got..])?;
        if n == 0 {
            break;
        }
        got += n;
    }
    let utf16le = got == 2 && head == [0xFF, 0xFE];
    let utf16be = got == 2 && head == [0xFE, 0xFF];
    let mut start = len.saturating_sub(max_bytes);
    let truncated = start > 0;
    if (utf16le || utf16be) && start % 2 != 0 {
        start -= 1;
    }
    file.seek(SeekFrom::Start(start))?;
    let mut buf = Vec::new();
    file.read_to_end(&mut buf)?;
    let mut text = if utf16le || utf16be {
        let units: Vec<u16> = buf
            .chunks_exact(2)
            .map(|c| {
                if utf16le {
                    u16::from_le_bytes([c[0], c[1]])
                } else {
                    u16::from_be_bytes([c[0], c[1]])
                }
            })
            .collect();
        let body = if start == 0 && units.first() == Some(&0xFEFF) {
            units.get(1..).unwrap_or(&[])
        } else {
            &units[..]
        };
        String::from_utf16_lossy(body)
    } else {
        let bytes = if start == 0 && buf.starts_with(&[0xEF, 0xBB, 0xBF]) {
            buf.get(3..).unwrap_or(&[])
        } else {
            &buf[..]
        };
        String::from_utf8_lossy(bytes).into_owned()
    };
    if truncated {
        if let Some(pos) = text.find('\n') {
            text = text.get(pos + 1..).unwrap_or("").to_string();
        }
    }
    Ok(text)
}

/// Parse `key=value` lines into a map. Empty lines and `#`/`;` comments are
/// skipped; keys and values are trimmed.
pub fn parse_expect(text: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let (k, v) = (k.trim(), v.trim());
            if !k.is_empty() {
                map.insert(k.to_string(), v.to_string());
            }
        }
    }
    map
}

/// Parse the kit cuts file (a JSON object with a `cuts` array of `pattern`/`what` rows).
pub fn parse_cuts(json: &Value) -> Vec<Cut> {
    let mut out = Vec::new();
    if let Some(rows) = json.get("cuts").and_then(Value::as_array) {
        for row in rows {
            let pattern = row.get("pattern").and_then(Value::as_str).unwrap_or("");
            let what = row.get("what").and_then(Value::as_str).unwrap_or("");
            if !pattern.is_empty() {
                out.push(Cut {
                    pattern: pattern.to_string(),
                    what: what.to_string(),
                });
            }
        }
    }
    out
}

fn parse_bool_flag(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "on" | "yes" => Some(true),
        "0" | "false" | "off" | "no" => Some(false),
        _ => None,
    }
}

/// Parses single-line space-separated `key=value` receipts, e.g.:
/// `profile=series-s output=1920x1080 internal=1280x720 upscaler=title_taau scale_override=false shader_math_lowered=false native_f16=false`
pub fn parse_kv_receipt(line: &str) -> Option<KvReceipt> {
    let mut out = KvReceipt::default();
    let mut saw_any = false;
    for tok in line.split_whitespace() {
        let Some((k, raw_v)) = tok.split_once('=') else { continue };
        let v = raw_v.trim_end_matches([',', ';', '.', ')']);
        match k.to_ascii_lowercase().as_str() {
            "profile" => {
                out.profile = Some(v.to_ascii_lowercase());
                saw_any = true;
            }
            "output" => {
                out.output = Some(v.to_ascii_lowercase());
                saw_any = true;
            }
            "internal" => {
                out.internal = Some(v.to_ascii_lowercase());
                saw_any = true;
            }
            "upscaler" => {
                out.upscaler = Some(v.to_ascii_lowercase());
                saw_any = true;
            }
            "scale_override" => {
                out.scale_override = parse_bool_flag(v);
                saw_any = true;
            }
            "shader_math_lowered" => {
                out.shader_math_lowered = parse_bool_flag(v);
                saw_any = true;
            }
            "native_f16" | "native_16" => {
                out.native_f16 = parse_bool_flag(v);
                saw_any = true;
            }
            _ => {}
        }
    }
    saw_any.then_some(out)
}

/// Extracts the last `key=value` receipt line from a log, merging fields if needed.
pub fn last_kv_receipt(log: &str) -> Option<KvReceipt> {
    let mut found: Option<KvReceipt> = None;
    for line in strip_ansi(log).lines() {
        if let Some(rcpt) = parse_kv_receipt(line) {
            found = Some(rcpt);
        }
    }
    found
}

/// True when `(internal, output)` matches the declared console baseline.
#[allow(dead_code)]
pub fn matches_console_baseline(console: &str, internal: &str, output: &str) -> bool {
    baseline_mismatch_reason(console, internal, output).is_none()
}

/// Returns an explicit mismatch reason when `(internal, output)` does not match the console baseline.
#[allow(dead_code)]
pub fn baseline_mismatch_reason(console: &str, internal: &str, output: &str) -> Option<String> {
    let (want_internal, want_output) = match console.to_ascii_lowercase().as_str() {
        "series-s" | "ss" => ("1280x720", "1920x1080"),
        "series-x" | "sx" => ("2560x1440", "3840x2160"),
        _ => return Some(format!("unknown console profile '{console}'")),
    };
    if internal == want_internal && output == want_output {
        None
    } else {
        Some(format!(
            "{console} baseline expects {want_internal} internal -> {want_output} output, got {internal} internal -> {output} output"
        ))
    }
}

/// The options of one readback line, after its "readback #1:". Names in lower case.
fn readback_values(body: &str) -> BTreeMap<String, String> {
    body.split_whitespace()
        .filter_map(|token| token.split_once('='))
        .filter(|(key, _)| !key.is_empty())
        .map(|(key, value)| (key.to_lowercase(), value.to_string()))
        .collect()
}

/// What the game ran with, by the last readback in its log. Empty without a readback.
pub fn last_readback(log: &str) -> BTreeMap<String, String> {
    let log = strip_ansi(log);
    let last = res().and_then(|r| r.readback.find_iter(&log).last());
    last.and_then(|mark| log.get(mark.end()..)?.lines().next())
        .map(readback_values)
        .unwrap_or_default()
}

/// The first "console  Xbox Series X" line of a log that names another console than `console`.
pub fn other_console(log: &str, console: &str) -> Option<String> {
    other_console_in(res()?, &strip_ansi(log), console)
}

fn other_console_in(r: &Res, log: &str, console: &str) -> Option<String> {
    r.console
        .captures_iter(log)
        .filter_map(|caps| caps.get(1))
        .map(|name| name.as_str())
        .find(|name| !format!("series-{name}").eq_ignore_ascii_case(console))
        .map(|name| format!("Xbox Series {}", name.to_uppercase()))
}

/// What to try after a GPU error.
pub const GPU_ADVICE: &str = "Check run.json exit code, lower console preset/cap, close background GPU apps, or reset any GPU overclock/undervolt.";

/// The text for 0x887A0006.
pub fn device_hung() -> Crash {
    Crash {
        code: "gpu_device_hung".into(),
        title: "GPU stopped responding (0x887A0006 / DXGI_ERROR_DEVICE_HUNG)".into(),
        advice: GPU_ADVICE.into(),
    }
}

/// A game's exit code as decimal, hex and, when it is a known one, its Windows name.
pub fn exit_code_text(code: i64) -> String {
    let value = code as u32;
    let name = match value {
        0x887A_0005 => " = DXGI_ERROR_DEVICE_REMOVED",
        0x887A_0006 => " = DXGI_ERROR_DEVICE_HUNG",
        0x887A_0007 => " = DXGI_ERROR_DEVICE_RESET",
        0x887A_0020 => " = DXGI_ERROR_DRIVER_INTERNAL_ERROR",
        0xC000_0005 => " = STATUS_ACCESS_VIOLATION",
        _ => "",
    };
    format!("{code} (0x{value:08X}{name})")
}

/// Name the crash culprit from the (ANSI stripped) log and the exit code.
pub fn classify_crash(log: &str, exit_code: Option<i64>) -> Option<Crash> {
    let crash = |code: &str, title: String, advice: &str| {
        Some(Crash { code: code.into(), title, advice: advice.into() })
    };
    let up = strip_ansi(log)
        .to_uppercase()
        .lines()
        .filter(|line| !line.contains("[ADVISOR]") && !line.contains("CAN CAUSE"))
        .collect::<Vec<_>>()
        .join("\n");
    let exit = exit_code.map_or(0, |c| (c as u64 & 0xFFFF_FFFF) as u32);
    if let Some(m) = res().and_then(|re| re.gpu_error.find(&up)) {
        if m.as_str() == "DXGI_ERROR_DEVICE_HUNG" {
            return Some(device_hung());
        }
        return crash(
            "gpu_device_lost",
            format!("The GPU reported a device error ({})", m.as_str()),
            GPU_ADVICE,
        );
    }
    let gpu = [
        (0x887A_0006u32, "gpu_device_hung", ""),
        (0x887A_0005, "gpu_device_removed", "The GPU driver removed the device"),
        (0x887A_0007, "gpu_device_reset", "The GPU device was reset"),
    ];
    let in_log = gpu.iter().find(|(value, ..)| up.contains(&format!("0X{value:08X}")));
    if let Some((value, code, title)) = in_log.or_else(|| gpu.iter().find(|(value, ..)| *value == exit)) {
        if *code == "gpu_device_hung" {
            return Some(device_hung());
        }
        return crash(code, format!("{title} (0x{value:08X})"), GPU_ADVICE);
    }
    if exit == 0xC000_0005 {
        return crash(
            "access_violation",
            "The game crashed with a memory access violation (0xC0000005)".into(),
            "Fly again. If it repeats, send the flight folder to the build's author.",
        );
    }
    if ["OUT OF MEMORY", "BAD_ALLOC", "COMMIT_LIMIT", "E_OUTOFMEMORY"]
        .iter()
        .any(|word| up.contains(word))
    {
        return crash(
            "out_of_memory",
            "The game ran out of memory".into(),
            "Close other apps, then fly again.",
        );
    }
    if up.contains("SHADER COMPIL") && up.contains("FAIL") {
        return crash(
            "shader_compile_failure",
            "A shader failed to compile".into(),
            "Fly again with the warm-up on: it clears this build's freecam shader cache first.",
        );
    }
    if exit != 0 {
        return crash(
            "process_exit",
            format!("The game exited with code 0x{exit:08X}"),
            "Fly again. If it repeats, send the flight folder to the build's author.",
        );
    }
    None
}

struct Res {
    skipped_draws: Regex,
    console: Regex,
    readback: Regex,
    fg_enabled: Regex,
    fg_env_gen: Regex,
    fg_env_gen2: Regex,
    sdk_frames: Regex,
    gpu_error: Regex,
}

impl Res {
    fn build() -> Option<Res> {
        let re = |p: &str| Regex::new(p).ok();
        Some(Res {
            skipped_draws: re(r"\bvk lists \([^\n]*?\bdispatches=(\d+) draws=(\d+) skipped=\[([\d, ]*)\]")?,
            console: re(r"(?im)^[ \t]*console[ \t]+Xbox Series ([SX])[ \t\r]*$")?,
            readback: re(r"(?im)^\s*readback\s*#\d+\s*:")?,
            fg_enabled: re(r"(?i)\bfg_enabled\s*=\s*true")?,
            fg_env_gen: re(r"\b[A-Z0-9_]+_FRAME_GENERATION\s*=\s*(?i:1|true|on)\b")?,
            fg_env_gen2: re(r"\b[A-Z0-9_]+_FRAMEGEN\s*=\s*(?i:1|true|on)\b")?,
            sdk_frames: re(r"(?im)\bsdk_presented_frames\s*=\s*(\d+)(?:[^.\d]|$)")?,
            gpu_error: re(r"(?i)\b(?:DXGI_ERROR_(?:DEVICE_HUNG|DEVICE_REMOVED|DEVICE_RESET|DRIVER_INTERNAL_ERROR)|VK_ERROR_DEVICE_LOST)\b")?,
        })
    }
}

fn res() -> Option<&'static Res> {
    static RES: OnceLock<Option<Res>> = OnceLock::new();
    RES.get_or_init(Res::build).as_ref()
}

/// Produce an objective measurement & metadata summary from the run's logs and facts.
/// No G0–G6 gate verdicts or REJECT/HOLD rubric scoring are computed.
pub fn audit(input: &Input) -> Audit {
    let cold = strip_ansi(input.cold_log);
    let measured = strip_ansi(input.measured_log);
    let combined = if cold.is_empty() {
        measured.clone()
    } else {
        format!("{cold}\n{measured}")
    };

    let mut readbacks = 0usize;
    let mut readback = BTreeMap::new();
    let mut skipped_draws = [None, None];
    let mut sdk_presented_frames = None;
    let mut fg_in_log = false;
    let mut notes = Vec::new();
    let mut findings = Vec::new();

    if let Some(r) = res() {
        let mut last_end = None;
        for m in r.readback.find_iter(&combined) {
            readbacks += 1;
            last_end = Some(m.end());
        }
        if let Some(end) = last_end {
            if let Some(line) = combined.get(end..).and_then(|rest| rest.lines().next()) {
                readback = readback_values(line);
            }
        }
        if let Some(other) = other_console_in(r, &combined, input.console) {
            notes.push(format!("Log reported {other} instead of {}", input.console));
        }
        skipped_draws = [&cold, &measured].map(|log| SkippedDraws::read(r, log));
        for (flight, count) in ["warm-up", "measured"].into_iter().zip(skipped_draws) {
            if let Some(count) = count {
                findings.push(Finding {
                    what: format!("Draws in the {flight} flight: {}", count.text()),
                    evidence: String::new(),
                });
            }
        }
        sdk_presented_frames = r
            .sdk_frames
            .captures_iter(&combined)
            .filter_map(|c| c[1].parse::<u64>().ok())
            .max();
        fg_in_log = r.fg_enabled.is_match(&combined)
            || r.fg_env_gen.is_match(&combined)
            || r.fg_env_gen2.is_match(&combined);
    }

    let kv_receipt = last_kv_receipt(&combined);
    let generated_frames = sdk_presented_frames.map(|sdk| input.frames.saturating_sub(sdk));
    let frame_generation_active = if fg_in_log || generated_frames.is_some_and(|g| g > 1) {
        Some(true)
    } else if let Some(off) = input.frame_generation_off {
        Some(!off)
    } else {
        None
    };

    let valid = input.completed && input.frames > 0;
    Audit {
        valid,
        completed: input.completed,
        console: input.console.to_string(),
        frames: input.frames,
        sdk_presented_frames,
        generated_frames,
        frame_generation_active,
        kv_receipt,
        readback,
        readbacks,
        notes,
        findings,
        skipped_draws,
    }
}

impl Audit {
    /// Records an informational note on the measurement receipt without applying any gate verdict.
    pub fn add_note(&mut self, note: &str) {
        let trimmed = note.trim();
        if !trimmed.is_empty() {
            self.notes.push(trimmed.to_string());
        }
    }

    /// Serializes the objective measurement & receipt metadata JSON (no G0–G6 verdicts).
    pub fn to_json(&self, run_dir: &str, generated_utc: &str, run_status: &str) -> Value {
        let mut out = json!({
            "schema": "meridian/measurement-receipt",
            "runDir": run_dir,
            "generatedUtc": generated_utc,
            "runStatus": run_status,
            "valid": self.valid,
            "completed": self.completed,
            "console": self.console,
            "frames": {
                "presented": self.frames,
                "sdk_presented": self.sdk_presented_frames,
                "generated": self.generated_frames,
                "frame_generation_active": self.frame_generation_active,
            },
            "kv_receipt": self.kv_receipt,
            "readback": self.readback,
            "readbacks": self.readbacks,
            "notes": self.notes,
            "findings": self.findings.iter().map(|f| json!({"what": f.what, "evidence": f.evidence})).collect::<Vec<_>>(),
        });
        if self.skipped_draws.iter().any(Option::is_some) {
            out["skippedDraws"] = json!({
                "warmup": self.skipped_draws[0].map(SkippedDraws::to_json),
                "measured": self.skipped_draws[1].map(SkippedDraws::to_json),
            });
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strip_ansi_removes_escape_families_and_keeps_plain_text() {
        assert_eq!(strip_ansi("plain text 123"), "plain text 123");
        assert_eq!(strip_ansi("\x1b[31mred\x1b[0m \x1b]0;title\x07ok"), "red ok");
    }

    #[test]
    fn read_log_tail_handles_utf8_and_utf16_boms() {
        let dir = std::env::temp_dir().join(format!("meridian-audit-tail-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let p8 = dir.join("u8.log");
        std::fs::write(&p8, b"\xEF\xBB\xBFline1\nline2\n").unwrap();
        assert_eq!(read_log_tail(&p8, 1024).unwrap(), "line1\nline2\n");

        let p16 = dir.join("u16.log");
        let mut raw = vec![0xFF, 0xFE];
        for u in "a\nb\n".encode_utf16() {
            raw.extend_from_slice(&u.to_le_bytes());
        }
        std::fs::write(&p16, raw).unwrap();
        assert_eq!(read_log_tail(&p16, 1024).unwrap(), "a\nb\n");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn parse_expect_trims_comments_and_bom() {
        let map = parse_expect("\u{feff}# comment\n; semi\n  frame_rate = 60 \n\nsync_interval=1\n");
        assert_eq!(map.get("frame_rate").map(String::as_str), Some("60"));
        assert_eq!(map.get("sync_interval").map(String::as_str), Some("1"));
        assert_eq!(map.len(), 2);
    }

    #[test]
    fn parse_kv_receipt_reads_console_and_shader_flags() {
        let line = "profile=series-s output=1920x1080 internal=1280x720 upscaler=title_taau scale_override=false shader_math_lowered=false native_f16=true";
        let r = parse_kv_receipt(line).unwrap();
        assert_eq!(r.profile.as_deref(), Some("series-s"));
        assert_eq!(r.output.as_deref(), Some("1920x1080"));
        assert_eq!(r.internal.as_deref(), Some("1280x720"));
        assert_eq!(r.upscaler.as_deref(), Some("title_taau"));
        assert_eq!(r.scale_override, Some(false));
        assert_eq!(r.shader_math_lowered, Some(false));
        assert_eq!(r.native_f16, Some(true));
        assert!(matches_console_baseline("series-s", "1280x720", "1920x1080"));
        assert!(matches_console_baseline("series-x", "2560x1440", "3840x2160"));
        assert!(!matches_console_baseline("series-s", "1920x1080", "1920x1080"));
        let mismatch = baseline_mismatch_reason("series-s", "1920x1080", "1920x1080").unwrap();
        assert!(mismatch.contains("1280x720 internal -> 1920x1080 output"), "{mismatch}");
        assert!(mismatch.contains("got 1920x1080 internal -> 1920x1080 output"), "{mismatch}");
        assert!(!matches_console_baseline("series-x", "1280x720", "1920x1080"));
    }

    #[test]
    fn classify_crash_identifies_gpu_oom_shader_and_exit_codes() {
        assert_eq!(classify_crash("DXGI_ERROR_DEVICE_HUNG", None).unwrap().code, "gpu_device_hung");
        assert_eq!(classify_crash("clean", Some(0x887A_0005)).unwrap().code, "gpu_device_removed");
        assert_eq!(classify_crash("clean", Some(0xC000_0005u32 as i64)).unwrap().code, "access_violation");
        assert_eq!(classify_crash("fatal out of memory", None).unwrap().code, "out_of_memory");
        assert_eq!(classify_crash("shader compile failed", None).unwrap().code, "shader_compile_failure");
        assert_eq!(classify_crash("[advisor] can cause 0x887A0005", Some(0)), None);
    }

    #[test]
    fn audit_emits_objective_measurement_receipt_without_gates_or_verdicts() {
        let log = "console Xbox Series X\n\
profile=series-x output=3840x2160 internal=2560x1440 upscaler=fsr scale_override=false shader_math_lowered=false native_f16=true\n\
readback #1: frame_rate=60 sync_interval=1\n\
sdk_presented_frames=1200\n";
        let expect = BTreeMap::new();
        let mut res = audit(&Input {
            cold_log: "",
            measured_log: log,
            console: "series-x",
            expect: &expect,
            cuts: &[],
            fps_cap: 60,
            frames: 2400,
            cold_cache_wiped: Some(true),
            frame_generation_off: Some(false),
            completed: true,
        });
        res.add_note("objective note");
        assert!(res.valid);
        assert_eq!(res.sdk_presented_frames, Some(1200));
        assert_eq!(res.generated_frames, Some(1200));
        assert_eq!(res.frame_generation_active, Some(true));
        assert_eq!(res.readbacks, 1);
        assert_eq!(res.readback.get("frame_rate").map(String::as_str), Some("60"));

        let doc = res.to_json("run-1", "2026-12-30T00:00:00Z", "COMPLETED");
        assert_eq!(doc["valid"], true);
        assert_eq!(doc["frames"]["presented"], 2400);
        assert_eq!(doc["frames"]["generated"], 1200);
        assert_eq!(doc["kv_receipt"]["profile"], "series-x");
        assert!(doc.get("overall").is_none(), "must not emit G0-G6 overall verdict: {doc}");
        assert!(doc.get("gates").is_none(), "must not emit G0-G6 gates: {doc}");
    }
}
