//! `KvReceipt` console-baseline checks from the clean-room specification.
//!
//! This module has no sibling `clean_room` imports, so it can compile on its own.
//! Legacy whitespace-separated `key=value` receipts and structured baseline
//! resolution telemetry are both accepted. Internal size is never copied from
//! output size.

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KvReceipt {
    pub profile: Option<String>,
    pub output: Option<String>,
    pub internal: Option<String>,
    pub upscaler: Option<String>,
    pub scale_override: Option<bool>,
    pub shader_math_lowered: Option<bool>,
    pub native_f16: Option<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BaselineVerdict {
    Pass,
    Hold,
    Fail,
}

pub fn parse_bool_flag(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "on" | "yes" => Some(true),
        "0" | "false" | "off" | "no" => Some(false),
        _ => None,
    }
}

/// Parse one `key=value` receipt line. Unknown keys are ignored.
pub fn parse_kv_receipt(line: &str) -> Option<KvReceipt> {
    let mut out = KvReceipt::default();
    let mut saw_any = false;
    for tok in line.split_whitespace() {
        let Some((key, raw)) = tok.split_once('=') else {
            continue;
        };
        let value = normalize_token(raw);
        match key.to_ascii_lowercase().as_str() {
            "profile" => {
                out.profile = Some(value.to_ascii_lowercase());
                saw_any = true;
            }
            "output" => {
                out.output = Some(value.to_ascii_lowercase());
                saw_any = true;
            }
            "internal" => {
                out.internal = Some(value.to_ascii_lowercase());
                saw_any = true;
            }
            "upscaler" => {
                out.upscaler = Some(value.to_ascii_lowercase());
                saw_any = true;
            }
            "scale_override" => {
                out.scale_override = parse_bool_flag(&value);
                saw_any = true;
            }
            "shader_math_lowered" => {
                out.shader_math_lowered = parse_bool_flag(&value);
                saw_any = true;
            }
            "native_f16" | "native_16" => {
                out.native_f16 = parse_bool_flag(&value);
                saw_any = true;
            }
            _ => {}
        }
    }
    saw_any.then_some(out)
}

/// True when both internal and output sizes are present. Output alone is never enough.
pub fn receipt_is_complete(receipt: &KvReceipt) -> bool {
    nonempty(receipt.internal.as_deref()) && nonempty(receipt.output.as_deref())
}

/// Parse one legacy `KvReceipt` line or one structured telemetry record.
/// Missing internal stays missing; it is never inferred from output.
pub fn parse_baseline_record(text: &str) -> Option<KvReceipt> {
    let mut receipt = parse_kv_receipt(text).unwrap_or_default();
    fill_structured_fields(text, &mut receipt);
    receipt_has_any(&receipt).then_some(receipt)
}

/// Last complete baseline receipt in a log. Incomplete records are skipped.
pub fn complete_receipt_from_log(log: &str) -> Option<KvReceipt> {
    log.lines()
        .rev()
        .find_map(|line| parse_baseline_record(line).filter(receipt_is_complete))
}

/// Measured log wins when it holds a complete receipt; otherwise the cold log.
pub fn complete_receipt_from_logs(measured: &str, cold: &str) -> Option<KvReceipt> {
    complete_receipt_from_log(measured).or_else(|| complete_receipt_from_log(cold))
}

fn console_baseline(console: &str) -> Option<(&'static str, &'static str)> {
    match console.to_ascii_lowercase().as_str() {
        "series-s" | "ss" => Some(("1280x720", "1920x1080")),
        "series-x" | "sx" => Some(("2560x1440", "3840x2160")),
        _ => None,
    }
}

fn profile_console(profile: &str) -> Option<&'static str> {
    match profile.to_ascii_lowercase().as_str() {
        "series-s" | "ss" => Some("series-s"),
        "series-x" | "sx" => Some("series-x"),
        _ => None,
    }
}

/// Exact console sizes, no pixel slack. `native_16` is card capability only.
pub fn check_kv_baseline(console: &str, receipt: Option<&KvReceipt>) -> BaselineVerdict {
    let Some(receipt) = receipt else {
        return BaselineVerdict::Hold;
    };
    let Some((want_internal, want_output)) = console_baseline(console) else {
        return BaselineVerdict::Hold;
    };
    if let Some(profile) = receipt.profile.as_deref() {
        match profile_console(profile) {
            Some(found) if found != console_baseline_id(console) => return BaselineVerdict::Fail,
            None => return BaselineVerdict::Hold,
            _ => {}
        }
    }
    if receipt.scale_override == Some(true) {
        return BaselineVerdict::Fail;
    }
    match (receipt.internal.as_deref(), receipt.output.as_deref()) {
        (Some(internal), Some(output)) if internal == want_internal && output == want_output => {
            BaselineVerdict::Pass
        }
        (Some(_), Some(_)) => BaselineVerdict::Fail,
        _ => BaselineVerdict::Hold,
    }
}

fn console_baseline_id(console: &str) -> &'static str {
    match console.to_ascii_lowercase().as_str() {
        "series-x" | "sx" => "series-x",
        _ => "series-s",
    }
}

pub fn shader_math_is_lowered(receipt: &KvReceipt) -> bool {
    receipt.shader_math_lowered == Some(true)
}

fn nonempty(value: Option<&str>) -> bool {
    value.is_some_and(|v| !v.is_empty())
}

fn receipt_has_any(receipt: &KvReceipt) -> bool {
    receipt.profile.is_some()
        || receipt.output.is_some()
        || receipt.internal.is_some()
        || receipt.upscaler.is_some()
        || receipt.scale_override.is_some()
        || receipt.shader_math_lowered.is_some()
        || receipt.native_f16.is_some()
}

fn normalize_token(raw: &str) -> String {
    raw.trim()
        .trim_matches(|c| c == '"' || c == '\'')
        .trim_end_matches([',', ';', '.', ')'])
        .trim_matches(|c| c == '"' || c == '\'')
        .to_string()
}

fn parse_size(raw: &str) -> Option<String> {
    let value = normalize_token(raw).to_ascii_lowercase();
    let (width, height) = value.split_once('x')?;
    if width.is_empty()
        || height.is_empty()
        || !width.chars().all(|c| c.is_ascii_digit())
        || !height.chars().all(|c| c.is_ascii_digit())
    {
        return None;
    }
    Some(format!("{width}x{height}"))
}

fn fill_structured_fields(text: &str, receipt: &mut KvReceipt) {
    if receipt.internal.as_deref().and_then(parse_size).is_none() {
        if let Some(size) = structured_size(text, INTERNAL_KEYS) {
            receipt.internal = Some(size);
        }
    } else if let Some(size) = receipt.internal.as_deref().and_then(parse_size) {
        receipt.internal = Some(size);
    }
    if receipt.output.as_deref().and_then(parse_size).is_none() {
        if let Some(size) = structured_size(text, OUTPUT_KEYS) {
            receipt.output = Some(size);
        }
    } else if let Some(size) = receipt.output.as_deref().and_then(parse_size) {
        receipt.output = Some(size);
    }
    if receipt.profile.is_none() {
        if let Some(value) = structured_text(text, &["profile"]) {
            receipt.profile = Some(value.to_ascii_lowercase());
        }
    }
    if receipt.upscaler.is_none() {
        if let Some(value) = structured_text(text, &["upscaler"]) {
            receipt.upscaler = Some(value.to_ascii_lowercase());
        }
    }
    if receipt.scale_override.is_none() {
        if let Some(value) = structured_text(text, &["scale_override"]) {
            receipt.scale_override = parse_bool_flag(&value);
        }
    }
    if receipt.shader_math_lowered.is_none() {
        if let Some(value) = structured_text(text, &["shader_math_lowered"]) {
            receipt.shader_math_lowered = parse_bool_flag(&value);
        }
    }
    if receipt.native_f16.is_none() {
        if let Some(value) = structured_text(text, &["native_f16", "native_16"]) {
            receipt.native_f16 = parse_bool_flag(&value);
        }
    }
}

/// Live internal size keys. `max_render` is a context maximum, not a run size.
const INTERNAL_KEYS: &[&str] = &["internal", "internal_resolution", "internal_res", "render", "render_size"];
/// Live output size keys. `max_upscale` is a context maximum, not a run size.
const OUTPUT_KEYS: &[&str] = &["output", "output_resolution", "output_res", "upscale", "upscale_size"];

fn structured_size(text: &str, keys: &[&str]) -> Option<String> {
    keys.iter().find_map(|key| structured_text(text, &[*key]).and_then(|value| parse_size(&value)))
}

fn structured_text(text: &str, keys: &[&str]) -> Option<String> {
    keys.iter().find_map(|key| assignment_value(text, key))
}

fn assignment_value(text: &str, key: &str) -> Option<String> {
    let lower = text.to_ascii_lowercase();
    let key = key.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let mut start = 0;
    while let Some(rel) = lower[start..].find(&key) {
        let at = start + rel;
        let after_key = at + key.len();
        if key_boundary(bytes, at, after_key) {
            if let Some(value) = value_after_key(text, after_key) {
                return Some(value);
            }
        }
        start = at + 1;
    }
    None
}

fn key_boundary(bytes: &[u8], start: usize, end: usize) -> bool {
    let before_ok = start == 0 || !is_key_char(bytes[start - 1]);
    let after_ok = end == bytes.len() || !is_key_char(bytes[end]);
    before_ok && after_ok
}

fn is_key_char(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

fn value_after_key(text: &str, mut index: usize) -> Option<String> {
    let bytes = text.as_bytes();
    index = skip_ws_and_quotes(bytes, index);
    if index >= bytes.len() || (bytes[index] != b'=' && bytes[index] != b':') {
        return None;
    }
    index += 1;
    index = skip_ws_and_quotes(bytes, index);
    if index >= bytes.len() {
        return None;
    }
    let rest = &text[index..];
    let raw = rest
        .split(|c: char| c.is_whitespace() || c == ',' || c == ';' || c == '}' || c == ']')
        .next()
        .unwrap_or("");
    let value = normalize_token(raw);
    (!value.is_empty()).then_some(value)
}

fn skip_ws_and_quotes(bytes: &[u8], mut index: usize) -> usize {
    while index < bytes.len() && (bytes[index].is_ascii_whitespace() || bytes[index] == b'"' || bytes[index] == b'\'')
    {
        index += 1;
    }
    index
}

#[cfg(test)]
mod tests {
    use super::*;

    const SERIES_S_KV: &str =
        "profile=series-s internal=1280x720 output=1920x1080 upscaler=title scale_override=false";
    const SERIES_S_STRUCTURED: &str =
        "upscaler: the title's own FidelityFX path: its own render size, kept render=1280x720 output=1920x1080";
    const SERIES_S_FSR: &str =
        "FSR: the title's own path: its first dispatch sharpen=false render=1280x720 upscale=1920x1080";
    const SERIES_S_JSON: &str =
        r#"{"profile":"series-s","internal":"1280x720","output":"1920x1080","scale_override":false}"#;
    const OUTPUT_ONLY: &str = "resolution     the title's output size this run: 1920x1080 from LARP_RESOLUTION";
    const UI_OUTPUT_ONLY: &str = "ui layout      output 1920x1080; the title's UI plane as it came: on 1, 3840x2160";
    const MAX_ONLY: &str = "FSR: the title's upscaler context made flags=0x29 max_render=1280x720 max_upscale=1920x1080";

    #[test]
    fn legacy_kv_receipt_still_parses_complete_baseline() {
        let receipt = parse_kv_receipt(SERIES_S_KV).unwrap();
        assert!(receipt_is_complete(&receipt));
        assert_eq!(receipt.internal.as_deref(), Some("1280x720"));
        assert_eq!(receipt.output.as_deref(), Some("1920x1080"));
        assert_eq!(check_kv_baseline("series-s", Some(&receipt)), BaselineVerdict::Pass);
    }

    #[test]
    fn complete_structured_render_output_is_a_baseline_receipt() {
        for line in [SERIES_S_STRUCTURED, SERIES_S_FSR, SERIES_S_JSON] {
            let receipt = parse_baseline_record(line).unwrap();
            assert!(receipt_is_complete(&receipt), "{line}");
            assert_eq!(receipt.internal.as_deref(), Some("1280x720"), "{line}");
            assert_eq!(receipt.output.as_deref(), Some("1920x1080"), "{line}");
            assert_eq!(
                check_kv_baseline("series-s", Some(&receipt)),
                BaselineVerdict::Pass,
                "{line}"
            );
        }
    }

    #[test]
    fn quoted_structured_sizes_are_accepted() {
        let receipt = parse_baseline_record(r#"render="1280x720" output="1920x1080""#).unwrap();
        assert!(receipt_is_complete(&receipt));
        assert_eq!(check_kv_baseline("series-s", Some(&receipt)), BaselineVerdict::Pass);
    }

    #[test]
    fn incomplete_structured_data_never_infers_internal_from_output() {
        for line in [
            OUTPUT_ONLY,
            UI_OUTPUT_ONLY,
            "output=1920x1080",
            "upscale=1920x1080",
            r#"{"output":"1920x1080"}"#,
            "features=[series_s,1920x1080]",
            MAX_ONLY,
            "render=1280x720",
        ] {
            let parsed = parse_baseline_record(line);
            assert!(
                parsed.as_ref().is_none_or(|receipt| !receipt_is_complete(receipt)),
                "{line}: {parsed:?}"
            );
            if let Some(receipt) = parsed.as_ref() {
                if receipt.output.is_some() && receipt.internal.is_none() {
                    assert_eq!(
                        check_kv_baseline("series-s", Some(receipt)),
                        BaselineVerdict::Hold,
                        "{line}"
                    );
                }
            }
            assert!(complete_receipt_from_log(line).is_none(), "{line}");
        }
    }

    #[test]
    fn max_render_is_not_treated_as_live_internal_size() {
        let parsed = parse_baseline_record(MAX_ONLY);
        assert!(parsed.as_ref().is_none_or(|receipt| receipt.internal.is_none()));
        assert!(complete_receipt_from_log(MAX_ONLY).is_none());
    }

    #[test]
    fn measured_complete_receipt_outranks_cold_log() {
        let measured = SERIES_S_STRUCTURED;
        let cold = "profile=series-x internal=2560x1440 output=3840x2160";
        let receipt = complete_receipt_from_logs(measured, cold).unwrap();
        assert_eq!(receipt.internal.as_deref(), Some("1280x720"));
        assert_eq!(receipt.output.as_deref(), Some("1920x1080"));
    }

    #[test]
    fn incomplete_measured_falls_back_to_complete_cold_receipt() {
        let receipt = complete_receipt_from_logs(OUTPUT_ONLY, SERIES_S_KV).unwrap();
        assert_eq!(receipt.internal.as_deref(), Some("1280x720"));
    }

    #[test]
    fn missing_internal_stays_hold_when_checked_without_a_complete_receipt() {
        assert_eq!(check_kv_baseline("series-s", None), BaselineVerdict::Hold);
        let partial = parse_baseline_record("output=1920x1080").unwrap();
        assert!(!receipt_is_complete(&partial));
        assert_eq!(check_kv_baseline("series-s", Some(&partial)), BaselineVerdict::Hold);
    }
}

/// Shadow comparison output. Compiles with the parent `clean_room` module.
#[cfg(test)]
mod shadow_output_tests {
    use super::super::shadow::{format_audit_diff, LegacyAuditView};

    fn good_csv() -> &'static str {
        "ProcessID,SwapChainAddress,PresentRuntime,CPUStartQPC,MsBetweenPresents,MsGPUBusy\n\
         10,0x1,DXGI,100,16.6,8.0\n\
         10,0x1,DXGI,200,16.7,8.1\n"
    }

    fn view<'a>(cold_log: &'a str, measured_log: &'a str) -> LegacyAuditView<'a> {
        LegacyAuditView {
            overall: "VALID",
            finding_count: 1,
            manual_review: false,
            crash_code: None,
            frames: 2,
            completed: true,
            console: "series-s",
            cold_log,
            measured_log,
            game_exit_code: Some(0),
            watchdog: false,
        }
    }

    #[test]
    fn shadow_complete_structured_receipt_is_present_and_can_pass_baseline() {
        let log = "upscaler: the title's own FidelityFX path: its own render size, kept render=1280x720 output=1920x1080\n\
                   RT: 10s refused builds=0 instance_misses=0 skipped_total=0 why_sum=2 blas=0/0 tlas=2/3 geom=0/0/0 remap_active_misses=0 lru_evicted=0 slab_mb=1\n\
                   waits_passed_unmet=0 forced_submissions=0 presents_waited_unmet=0\n\
                   loops_stopped=0 DEFAULT_LOOP_LIMIT=0 mesh_yz_ignored=0 indirect_dropped=0 DispatchMesh: 3 ExecuteIndirect=4\n";
        let diff = format_audit_diff(&view("", log), Some(good_csv()));
        assert!(diff.contains("baseline=pass"), "{diff}");
        assert!(diff.contains("receipt=present"), "{diff}");
        assert!(!diff.contains("partial:"), "{diff}");
    }

    #[test]
    fn shadow_complete_json_and_legacy_kv_still_present() {
        for log in [
            "profile=series-s internal=1280x720 output=1920x1080 scale_override=false",
            r#"{"profile":"series-s","internal":"1280x720","output":"1920x1080"}"#,
            "FSR: first dispatch render=1280x720 upscale=1920x1080",
        ] {
            let diff = format_audit_diff(&view("", log), Some(good_csv()));
            assert!(diff.contains("receipt=present"), "{log}: {diff}");
            assert!(diff.contains("baseline=pass"), "{log}: {diff}");
        }
    }

    #[test]
    fn shadow_incomplete_structured_data_keeps_hold_absent_and_partial_diagnostics() {
        let log = "resolution  the title's output size this run: 1920x1080 from LARP_RESOLUTION\n\
                   ui layout   output 1920x1080; UI plane 3840x2160\n\
                   settings upscaler=Game Default (TAAU), taa=2\n\
                   upscaler=off (LARP_UPSCALER), mode=1\n\
                   features=[series_s,1920x1080]";
        let diff = format_audit_diff(&view("", log), Some(good_csv()));
        assert!(diff.contains("status=VALID baseline=hold"), "{diff}");
        assert!(diff.contains("receipt=absent"), "{diff}");
        assert!(
            diff.contains("partial: profile=series_s output=1920x1080 upscaler=\"Game Default (TAAU)\" upscaler_override=\"off\""),
            "{diff}"
        );
    }

    #[test]
    fn shadow_output_only_json_does_not_invent_internal() {
        let diff = format_audit_diff(&view("", r#"{"output":"1920x1080","profile":"series-s"}"#), Some(good_csv()));
        assert!(diff.contains("baseline=hold"), "{diff}");
        assert!(diff.contains("receipt=absent"), "{diff}");
    }

    #[test]
    fn shadow_measured_structured_receipt_beats_cold_mismatch() {
        let measured = "render=1280x720 output=1920x1080";
        let cold = "profile=series-x internal=2560x1440 output=3840x2160";
        let diff = format_audit_diff(&view(cold, measured), Some(good_csv()));
        assert!(diff.contains("baseline=pass"), "{diff}");
        assert!(diff.contains("receipt=present"), "{diff}");
    }

    #[test]
    fn shadow_complete_structured_baseline_emits_no_g1b_verdict() {
        let log = "render=1280x720 output=1920x1080\nshader replaced hash=\"abc\"";
        let diff = format_audit_diff(&view("", log), Some(good_csv()));
        assert!(diff.contains("baseline=pass"), "{diff}");
        assert!(diff.contains("receipt=present"), "{diff}");
        assert!(diff.contains("status=VALID"), "{diff}");
        assert!(!diff.contains("g1b="), "{diff}");
    }

    #[test]
    fn shadow_ansi_structured_fields_are_read_after_strip() {
        let log = "kept \u{1b}[3mrender\u{1b}[0m\u{1b}[2m=\u{1b}[0m1280x720 \u{1b}[3moutput\u{1b}[0m\u{1b}[2m=\u{1b}[0m1920x1080";
        let diff = format_audit_diff(&view("", log), Some(good_csv()));
        assert!(diff.contains("receipt=present"), "{diff}");
        assert!(diff.contains("baseline=pass"), "{diff}");
    }

    #[test]
    fn series_s_1080p_internal_fails_baseline_check() {
        let log = "profile=series-s internal=1920x1080 output=1920x1080 upscaler=off";
        let receipt = super::complete_receipt_from_log(log).expect("complete receipt");
        assert_eq!(super::check_kv_baseline("series-s", Some(&receipt)), super::BaselineVerdict::Fail);
        let diff = format_audit_diff(&view("", log), Some(good_csv()));
        assert!(diff.contains("baseline=fail"), "{diff}");
    }
}
