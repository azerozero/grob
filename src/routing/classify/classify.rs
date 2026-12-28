//! Stateless complexity classifier for request routing.
//!
//! Assigns a [`ComplexityTier`] (trivial / medium / complex) to each
//! incoming request based on a weighted sum of observable signals.
//! The tier feeds into the provider-selection pipeline: lighter requests
//! can be routed to cheaper models, heavier ones to capable tiers.
//!
//! See `docs/how-to/auto-tune-routing.md` for tuning weights from trace data.

use crate::models::{
    CanonicalRequest, ContentBlock, KnownContentBlock, MessageContent, ToolResultContent,
};

/// Complexity tier assigned by the heuristic scorer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ComplexityTier {
    /// Short answer, lookup, simple generation.
    Trivial,
    /// Standard reasoning, moderate context.
    Medium,
    /// Deep reasoning, tool use, large context.
    Complex,
}

impl std::fmt::Display for ComplexityTier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ComplexityTier::Trivial => f.write_str("trivial"),
            ComplexityTier::Medium => f.write_str("medium"),
            ComplexityTier::Complex => f.write_str("complex"),
        }
    }
}

/// Configurable weights for each scoring signal.
///
/// All weights default to `1.0`. Set a weight to `0.0` to disable
/// the corresponding signal entirely.
#[derive(Debug, Clone, serde::Deserialize, serde::Serialize)]
pub struct ScoringWeights {
    /// Weight for the max_tokens signal.
    pub max_tokens: f32,
    /// Weight for the tool/tool_use presence signal.
    pub tools: f32,
    /// Weight for the context size (message count + estimated tokens) signal.
    pub context_size: f32,
    /// Weight for keyword detection in the prompt.
    pub keywords: f32,
    /// Weight for long system prompt detection.
    pub system_prompt: f32,
}

impl Default for ScoringWeights {
    fn default() -> Self {
        Self {
            max_tokens: 1.0,
            tools: 1.0,
            context_size: 1.0,
            keywords: 1.0,
            system_prompt: 1.0,
        }
    }
}

/// Thresholds that map the weighted score to a tier.
///
/// `score < medium_threshold` → Trivial
/// `score < complex_threshold` → Medium
/// otherwise → Complex
#[derive(Debug, Clone, serde::Deserialize, serde::Serialize)]
pub struct ScoringThresholds {
    /// Score below which the request is considered trivial.
    pub medium_threshold: f32,
    /// Score at or above which the request is considered complex.
    pub complex_threshold: f32,
}

impl Default for ScoringThresholds {
    fn default() -> Self {
        Self {
            medium_threshold: 2.0,
            complex_threshold: 5.0,
        }
    }
}

/// Scoring configuration combining weights and thresholds.
#[derive(Debug, Clone, Default, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct ScoringConfig {
    /// Per-signal weights.
    pub weights: ScoringWeights,
    /// Tier boundary thresholds.
    pub thresholds: ScoringThresholds,
}

// ── Signal scoring functions ─────────────────────────────────────────

/// Scores the `max_tokens` field.
///
/// - < 500 → 0 (trivial range)
/// - 500..4000 → 1 (medium range)
/// - >= 4000 → 3 (complex range)
#[inline]
fn score_max_tokens(max_tokens: u32) -> f32 {
    if max_tokens < 500 {
        0.0
    } else if max_tokens < 4000 {
        1.0
    } else {
        3.0
    }
}

/// Scores tool/tool_use presence.
///
/// Any tools defined → 3 (complex signal).
#[inline]
fn score_tools(request: &CanonicalRequest) -> f32 {
    match request.tools.as_ref() {
        Some(tools) if !tools.is_empty() => 3.0,
        _ => 0.0,
    }
}

/// Rough token estimate: ~4 chars per token (conservative, no tokenizer needed).
#[inline]
fn estimate_tokens(text: &str) -> usize {
    text.len() / 4
}

/// Scores context size from message count and estimated total tokens.
///
/// - <= 2 messages AND < 500 estimated tokens → 0
/// - <= 10 messages AND < 4000 estimated tokens → 1
/// - otherwise → 3
#[inline]
fn score_context_size(request: &CanonicalRequest) -> f32 {
    let msg_count = request.messages.len();
    let total_chars: usize = request
        .messages
        .iter()
        .map(|m| match &m.content {
            MessageContent::Text(t) => t.len(),
            MessageContent::Blocks(blocks) => blocks
                .iter()
                .filter_map(|b| b.as_text())
                .map(|t| t.len())
                .sum(),
        })
        .sum();
    let est_tokens = estimate_tokens_from_chars(total_chars);

    if msg_count <= 2 && est_tokens < 500 {
        0.0
    } else if msg_count <= 10 && est_tokens < 4000 {
        1.0
    } else {
        3.0
    }
}

/// Approximates token count by dividing character count by 4 (BPE heuristic for English prose).
#[inline]
pub(crate) fn estimate_tokens_from_chars(chars: usize) -> usize {
    chars / 4
}

/// Complexity-indicating keywords (lowercased for case-insensitive matching).
const COMPLEX_KEYWORDS: &[&str] = &[
    "refactor",
    "architect",
    "redesign",
    "migrate",
    "implement",
    "optimize",
];

const MEDIUM_KEYWORDS: &[&str] = &["debug", "explain", "analyze", "review", "compare", "test"];

/// Scores keyword presence in the last user message.
///
/// Complex keyword → 2, medium keyword → 1, none → 0.
fn score_keywords(request: &CanonicalRequest) -> f32 {
    let text = extract_last_user_text(request);
    let text = match text {
        Some(t) => t,
        None => return 0.0,
    };
    let lower = text.to_ascii_lowercase();

    for kw in COMPLEX_KEYWORDS {
        if lower.contains(kw) {
            return 2.0;
        }
    }
    for kw in MEDIUM_KEYWORDS {
        if lower.contains(kw) {
            return 1.0;
        }
    }
    0.0
}

/// Returns the text of the most recent `user`-role message, flattening content blocks, or `None` if none has text.
pub(crate) fn extract_last_user_text(request: &CanonicalRequest) -> Option<String> {
    let last_user = request.messages.iter().rev().find(|m| m.role == "user")?;
    match &last_user.content {
        MessageContent::Text(t) => Some(t.clone()),
        MessageContent::Blocks(blocks) => {
            let text: String = blocks
                .iter()
                .filter_map(|b| b.as_text())
                .collect::<Vec<_>>()
                .join(" ");
            if text.is_empty() {
                None
            } else {
                Some(text)
            }
        }
    }
}

/// Scores system prompt length.
///
/// - No system prompt or < 500 estimated tokens → 0
/// - >= 500 estimated tokens → 2
fn score_system_prompt(request: &CanonicalRequest) -> f32 {
    let text = match &request.system {
        Some(sp) => sp.to_text(),
        None => return 0.0,
    };
    let est_tokens = estimate_tokens(&text);
    if est_tokens >= 500 {
        2.0
    } else {
        0.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ToolUseRef<'a> {
    name: &'a str,
    input: &'a serde_json::Value,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ToolResultView {
    tool_use_id: String,
    content: String,
    is_error: bool,
}

/// Returns a conservative tier override for pure tool-result turns.
///
/// Coding agents often spend full-context requests on bookkeeping after a tool
/// returns. These turns are safe to downgrade only when the last user message is
/// made exclusively of successful, recognized tool results. Unknown outputs
/// fall back to the normal weighted scorer.
pub(crate) fn classify_tool_result_context(request: &CanonicalRequest) -> Option<ComplexityTier> {
    let results = last_user_tool_results(request)?;
    let mut selected = ComplexityTier::Trivial;

    for result in &results {
        if result.is_error || has_nonzero_exit_code(&result.content) {
            return Some(ComplexityTier::Complex);
        }

        let tool_use = find_tool_use(request, &result.tool_use_id)?;
        let tier = classify_single_tool_result(tool_use, &result.content)?;

        if tier == ComplexityTier::Complex {
            return Some(ComplexityTier::Complex);
        }
        if tier == ComplexityTier::Medium {
            selected = ComplexityTier::Medium;
        }
    }

    Some(selected)
}

fn classify_single_tool_result(tool_use: ToolUseRef<'_>, content: &str) -> Option<ComplexityTier> {
    if is_task_create_success(tool_use, content) || is_task_update_in_progress(tool_use, content) {
        return Some(ComplexityTier::Trivial);
    }

    if let Some(command) = command_from_tool_use(tool_use) {
        if is_simple_status_command(command) && is_short_success(content) {
            return Some(ComplexityTier::Trivial);
        }
        if is_successful_test_command(command, content) {
            return Some(ComplexityTier::Medium);
        }
    }

    None
}

fn last_user_tool_results(request: &CanonicalRequest) -> Option<Vec<ToolResultView>> {
    let last_user = request.messages.iter().rev().find(|m| m.role == "user")?;
    let MessageContent::Blocks(blocks) = &last_user.content else {
        return None;
    };

    let mut results = Vec::new();
    for block in blocks {
        match block {
            ContentBlock::Known(KnownContentBlock::ToolResult {
                tool_use_id,
                content,
                is_error,
                ..
            }) => results.push(ToolResultView {
                tool_use_id: tool_use_id.clone(),
                content: tool_result_text(content),
                is_error: *is_error,
            }),
            ContentBlock::Known(KnownContentBlock::Text { text, .. }) if text.trim().is_empty() => {
            }
            _ => return None,
        }
    }

    if results.is_empty() {
        None
    } else {
        Some(results)
    }
}

fn tool_result_text(content: &ToolResultContent) -> String {
    content.to_string()
}

fn find_tool_use<'a>(request: &'a CanonicalRequest, tool_use_id: &str) -> Option<ToolUseRef<'a>> {
    request.messages.iter().rev().find_map(|message| {
        if message.role != "assistant" {
            return None;
        }
        let MessageContent::Blocks(blocks) = &message.content else {
            return None;
        };
        blocks.iter().find_map(|block| match block {
            ContentBlock::Known(KnownContentBlock::ToolUse { id, name, input })
                if id == tool_use_id =>
            {
                Some(ToolUseRef { name, input })
            }
            _ => None,
        })
    })
}

fn is_task_create_success(tool_use: ToolUseRef<'_>, content: &str) -> bool {
    tool_use.name == "TaskCreate"
        && content.starts_with("Task #")
        && content.contains(" created successfully")
}

fn is_task_update_in_progress(tool_use: ToolUseRef<'_>, content: &str) -> bool {
    tool_use.name == "TaskUpdate"
        && tool_use
            .input
            .get("status")
            .and_then(serde_json::Value::as_str)
            == Some("in_progress")
        && content.starts_with("Updated task #")
}

fn command_from_tool_use(tool_use: ToolUseRef<'_>) -> Option<&str> {
    if !matches!(
        tool_use.name,
        "Bash" | "bash" | "exec_command" | "shell" | "functions.exec_command"
    ) {
        return None;
    }
    tool_use
        .input
        .get("cmd")
        .or_else(|| tool_use.input.get("command"))
        .and_then(serde_json::Value::as_str)
}

fn is_simple_status_command(command: &str) -> bool {
    let command = command.trim();
    command == "pwd"
        || command == "date"
        || is_git_status_command(command)
        || is_git_metadata_command(command)
}

fn is_git_status_command(command: &str) -> bool {
    command.starts_with("git ")
        && (command.ends_with(" status --short")
            || command.contains(" status --short ")
            || command.ends_with(" diff --check")
            || command.contains(" diff --check "))
}

fn is_git_metadata_command(command: &str) -> bool {
    command.starts_with("git ")
        && (command.ends_with(" branch --show-current")
            || command.contains(" branch --show-current ")
            || command.ends_with(" rev-parse --show-toplevel")
            || command.contains(" rev-parse --show-toplevel "))
}

/// Maximum byte length of a simple status result still treated as a trivial
/// turn. Output beyond this likely carries real signal worth the larger model.
const SHORT_SUCCESS_MAX_BYTES: usize = 2_000;
/// Maximum byte length of a successful test result still downgraded to the
/// medium tier. Larger output suggests a verbose or failing run.
const TEST_OUTPUT_MAX_BYTES: usize = 8_000;

fn is_short_success(content: &str) -> bool {
    content.len() <= SHORT_SUCCESS_MAX_BYTES && !has_nonzero_exit_code(content)
}

fn is_successful_test_command(command: &str, content: &str) -> bool {
    let command = command.trim();
    let is_test_command = command.starts_with("cargo test")
        || command.contains(" cargo test")
        || command.starts_with("cargo nextest run")
        || command.contains(" cargo nextest run");

    is_test_command
        && content.len() <= TEST_OUTPUT_MAX_BYTES
        && !has_nonzero_exit_code(content)
        // `", 0 failed"` is intentionally absent: it is a substring of
        // `" 0 failed"`, so the shorter marker already matches it.
        && (content.contains("test result: ok") || content.contains(" 0 failed"))
}

fn has_nonzero_exit_code(content: &str) -> bool {
    ["Process exited with code ", "Exit code: "]
        .iter()
        .filter_map(|marker| exit_code_after(content, marker))
        .any(|code| code != 0)
}

fn exit_code_after(content: &str, marker: &str) -> Option<i32> {
    let start = content.find(marker)? + marker.len();
    let rest = content[start..].trim_start();
    let len = rest
        .char_indices()
        .take_while(|(idx, ch)| ch.is_ascii_digit() || (*idx == 0 && *ch == '-'))
        .map(|(idx, ch)| idx + ch.len_utf8())
        .last()?;
    rest[..len].parse().ok()
}

// ── Public API ───────────────────────────────────────────────────────

/// Classifies request complexity as a pure, stateless function.
///
/// Computes a weighted sum of observable signals and maps it to a
/// [`ComplexityTier`]. Target latency: < 0.1 ms per call.
pub fn classify_complexity(request: &CanonicalRequest, config: &ScoringConfig) -> ComplexityTier {
    if let Some(tier) = classify_tool_result_context(request) {
        return tier;
    }

    let w = &config.weights;

    let score = w.max_tokens * score_max_tokens(request.max_tokens)
        + w.tools * score_tools(request)
        + w.context_size * score_context_size(request)
        + w.keywords * score_keywords(request)
        + w.system_prompt * score_system_prompt(request);

    if score < config.thresholds.medium_threshold {
        ComplexityTier::Trivial
    } else if score < config.thresholds.complex_threshold {
        ComplexityTier::Medium
    } else {
        ComplexityTier::Complex
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{
        ContentBlock, KnownContentBlock, Message, MessageContent, SystemPrompt, Tool,
        ToolResultContent,
    };

    fn simple_request(text: &str, max_tokens: u32) -> CanonicalRequest {
        CanonicalRequest {
            model: "test-model".to_string(),
            messages: vec![Message {
                role: "user".to_string(),
                content: MessageContent::Text(text.to_string()),
            }],
            max_tokens,
            thinking: None,
            temperature: None,
            top_p: None,
            top_k: None,
            stop_sequences: None,
            stream: None,
            metadata: None,
            system: None,
            tools: None,
            tool_choice: None,
            extensions: Default::default(),
        }
    }

    fn default_config() -> ScoringConfig {
        ScoringConfig::default()
    }

    // ── 1. Trivial: short prompt, low max_tokens, no tools ──

    #[test]
    fn trivial_hello() {
        let req = simple_request("hello", 100);
        let tier = classify_complexity(&req, &default_config());
        assert_eq!(tier, ComplexityTier::Trivial);
    }

    #[test]
    fn trivial_short_question() {
        let req = simple_request("What is 2+2?", 50);
        let tier = classify_complexity(&req, &default_config());
        assert_eq!(tier, ComplexityTier::Trivial);
    }

    // ── 2. Medium: moderate tokens or medium keywords ──

    #[test]
    fn medium_via_max_tokens_and_keyword() {
        // max_tokens 2000 → 1 + keyword "explain" → 1 = score 2 → medium
        let req = simple_request("explain how to sort an array", 2000);
        let tier = classify_complexity(&req, &default_config());
        assert_eq!(tier, ComplexityTier::Medium);
    }

    #[test]
    fn medium_via_keyword_debug() {
        // keyword "debug" = 1, max_tokens 600 → 1 → score = 2 → medium
        let req = simple_request("debug this function please", 600);
        let tier = classify_complexity(&req, &default_config());
        assert_eq!(tier, ComplexityTier::Medium);
    }

    #[test]
    fn medium_via_keyword_explain() {
        let req = simple_request("explain how this works", 1000);
        let tier = classify_complexity(&req, &default_config());
        // keyword "explain" = 1, max_tokens 1000 → 1, context = 0 → score = 2 → medium
        assert_eq!(tier, ComplexityTier::Medium);
    }

    // ── 3. Complex: tools + high max_tokens + system prompt ──

    #[test]
    fn complex_with_tools_and_high_tokens() {
        let mut req = simple_request("help me build this", 8000);
        req.tools = Some(vec![
            make_tool("tool1"),
            make_tool("tool2"),
            make_tool("tool3"),
            make_tool("tool4"),
            make_tool("tool5"),
        ]);
        let tier = classify_complexity(&req, &default_config());
        // tools = 3, max_tokens 8000 → 3 → score = 6 >= 5 → complex
        assert_eq!(tier, ComplexityTier::Complex);
    }

    #[test]
    fn complex_system_prompt_2000_tokens_plus_tools() {
        let long_system = "x".repeat(8000); // ~2000 tokens
        let mut req = simple_request("do something", 8000);
        req.system = Some(SystemPrompt::Text(long_system));
        req.tools = Some(vec![
            make_tool("t1"),
            make_tool("t2"),
            make_tool("t3"),
            make_tool("t4"),
            make_tool("t5"),
        ]);
        let tier = classify_complexity(&req, &default_config());
        // system_prompt = 2, tools = 3, max_tokens = 3 → score = 8 → complex
        assert_eq!(tier, ComplexityTier::Complex);
    }

    // ── 4. Hint override via ComplexityTier directly ──
    // (Hint is resolved upstream in dispatch; this test validates that
    //  the scoring returns what it computes, and the caller overrides.)

    #[test]
    fn scoring_ignores_metadata_hint() {
        // classify_complexity is pure — it does not read metadata.grob_hint.
        // The dispatch layer overrides the tier; scoring always computes.
        let mut req = simple_request("architect a distributed system", 8000);
        req.tools = Some(vec![make_tool("t1")]);
        let tier = classify_complexity(&req, &default_config());
        assert_eq!(tier, ComplexityTier::Complex);
        // A caller would override: if hint == Trivial { ComplexityTier::Trivial }
    }

    // ── 5. Edge cases ──

    #[test]
    fn edge_empty_request() {
        let req = CanonicalRequest {
            model: "test".to_string(),
            messages: vec![],
            max_tokens: 0,
            thinking: None,
            temperature: None,
            top_p: None,
            top_k: None,
            stop_sequences: None,
            stream: None,
            metadata: None,
            system: None,
            tools: None,
            tool_choice: None,
            extensions: Default::default(),
        };
        let tier = classify_complexity(&req, &default_config());
        // All signals = 0 → trivial
        assert_eq!(tier, ComplexityTier::Trivial);
    }

    #[test]
    fn edge_max_tokens_zero() {
        let req = simple_request("hello", 0);
        let tier = classify_complexity(&req, &default_config());
        assert_eq!(tier, ComplexityTier::Trivial);
    }

    #[test]
    fn edge_empty_tools_array() {
        let mut req = simple_request("hello", 100);
        req.tools = Some(vec![]);
        let tier = classify_complexity(&req, &default_config());
        // Empty tools array should not trigger tool signal
        assert_eq!(tier, ComplexityTier::Trivial);
    }

    // ── 6. Weight configuration ──

    #[test]
    fn custom_weights_disable_tools_signal() {
        let mut cfg = default_config();
        cfg.weights.tools = 0.0;
        let mut req = simple_request("hello", 100);
        req.tools = Some(vec![make_tool("t1")]);
        let tier = classify_complexity(&req, &cfg);
        // tools signal disabled → score stays trivial
        assert_eq!(tier, ComplexityTier::Trivial);
    }

    #[test]
    fn custom_thresholds() {
        let mut cfg = default_config();
        cfg.thresholds.medium_threshold = 0.5;
        cfg.thresholds.complex_threshold = 1.5;
        // keyword "debug" = 1 → score 1 ∈ [0.5, 1.5) → medium
        let req = simple_request("debug this", 100);
        let tier = classify_complexity(&req, &cfg);
        assert_eq!(tier, ComplexityTier::Medium);
    }

    // ── 7. Complex keywords ──

    #[test]
    fn complex_keyword_refactor() {
        // "refactor" = 2, max_tokens 4000 → 3 → score = 5 → complex
        let req = simple_request("refactor the auth module", 4000);
        let tier = classify_complexity(&req, &default_config());
        assert_eq!(tier, ComplexityTier::Complex);
    }

    // ── 8. Large context ──

    #[test]
    fn large_context_many_messages() {
        let mut req = simple_request("summarize", 100);
        // 15 messages → context_size = 3 (> 10 messages), score = 3 → medium
        req.messages = (0..15)
            .map(|i| Message {
                role: if i % 2 == 0 { "user" } else { "assistant" }.to_string(),
                content: MessageContent::Text("some conversation text here".to_string()),
            })
            .collect();
        let tier = classify_complexity(&req, &default_config());
        assert_eq!(tier, ComplexityTier::Medium);
    }

    // ── 9. Display impl ──

    #[test]
    fn display_tiers() {
        assert_eq!(ComplexityTier::Trivial.to_string(), "trivial");
        assert_eq!(ComplexityTier::Medium.to_string(), "medium");
        assert_eq!(ComplexityTier::Complex.to_string(), "complex");
    }

    // ── 10. System prompt blocks format ──

    #[test]
    fn system_prompt_blocks_scored() {
        use crate::models::SystemBlock;
        let mut req = simple_request("hello", 100);
        let long_text = "y".repeat(4000); // ~1000 tokens
        req.system = Some(SystemPrompt::Blocks(vec![SystemBlock {
            r#type: "text".to_string(),
            text: long_text,
            cache_control: None,
        }]));
        let tier = classify_complexity(&req, &default_config());
        // system_prompt = 2 → score = 2 → medium
        assert_eq!(tier, ComplexityTier::Medium);
    }

    // ── 11. Token estimation helpers (kill `/` → `*` mutants) ──

    #[test]
    fn estimate_tokens_divides_by_four() {
        // `text.len() / 4`: 2000 chars → 500 tokens.
        // The `/` → `*` mutant would yield 8_000_000.
        let text = "x".repeat(2000);
        assert_eq!(estimate_tokens(&text), 500);
        // A non-multiple-of-4 length must round down, not multiply up.
        assert_eq!(estimate_tokens("abcde"), 1);
    }

    #[test]
    fn estimate_tokens_from_chars_divides_by_four() {
        // `chars / 4`: 2000 → 500. The `/` → `*` mutant would yield 8000.
        assert_eq!(estimate_tokens_from_chars(2000), 500);
        assert_eq!(estimate_tokens_from_chars(7), 1);
    }

    // ── 12. Context-size medium boundary (kill `<` → `>`/`==` at line 154) ──

    #[test]
    fn context_size_under_token_cap_stays_below_complex() {
        // 3 messages (msg_count > 2 but <= 10) totalling ~600 estimated tokens
        // (2400 chars / 4). `est_tokens < 4000` holds, so context scores 1.0
        // and the only signal yields a total score of 1.0 → Trivial.
        //
        // The `<` → `>` (`600 > 4000`) and `<` → `==` (`600 == 4000`) mutants
        // both make the condition false, dropping the request into the complex
        // branch (3.0), which would classify it as Medium instead.
        let body = "y".repeat(800); // 800 chars per message → 2400 total
        let req = CanonicalRequest {
            model: "test".to_string(),
            messages: (0..3)
                .map(|_| Message {
                    role: "user".to_string(),
                    content: MessageContent::Text(body.clone()),
                })
                .collect(),
            max_tokens: 0,
            thinking: None,
            temperature: None,
            top_p: None,
            top_k: None,
            stop_sequences: None,
            stream: None,
            metadata: None,
            system: None,
            tools: None,
            tool_choice: None,
            extensions: Default::default(),
        };
        let tier = classify_complexity(&req, &default_config());
        assert_eq!(tier, ComplexityTier::Trivial);
    }

    // ── 13. Tool-result-aware routing ──

    #[test]
    fn task_create_tool_result_is_trivial_despite_tools_and_high_tokens() {
        let mut req = tool_result_request(
            "TaskCreate",
            serde_json::json!({"subject": "Discover the OpenAI audit slice"}),
            "Task #35 created successfully: Discover the OpenAI audit slice",
            false,
            8_000,
        );
        req.tools = Some(vec![make_tool("Read"), make_tool("Bash")]);

        let tier = classify_complexity(&req, &default_config());
        assert_eq!(tier, ComplexityTier::Trivial);
    }

    #[test]
    fn task_update_in_progress_tool_result_is_trivial() {
        let mut req = tool_result_request(
            "TaskUpdate",
            serde_json::json!({"taskId": "37", "status": "in_progress"}),
            "Updated task #37 status",
            false,
            8_000,
        );
        req.tools = Some(vec![make_tool("Read"), make_tool("Bash")]);

        let tier = classify_complexity(&req, &default_config());
        assert_eq!(tier, ComplexityTier::Trivial);
    }

    #[test]
    fn task_update_completed_falls_back_to_weighted_scoring() {
        let mut req = tool_result_request(
            "TaskUpdate",
            serde_json::json!({"taskId": "37", "status": "completed"}),
            "Updated task #37 status",
            false,
            8_000,
        );
        req.tools = Some(vec![make_tool("Read"), make_tool("Bash")]);

        let tier = classify_complexity(&req, &default_config());
        assert_eq!(tier, ComplexityTier::Complex);
    }

    #[test]
    fn tool_result_error_is_complex() {
        let mut req = tool_result_request(
            "Read",
            serde_json::json!({"file_path": "/missing"}),
            "File does not exist.",
            true,
            100,
        );
        req.tools = Some(vec![make_tool("Read")]);

        let tier = classify_complexity(&req, &default_config());
        assert_eq!(tier, ComplexityTier::Complex);
    }

    #[test]
    fn git_status_success_tool_result_is_trivial() {
        let mut req = tool_result_request(
            "exec_command",
            serde_json::json!({"cmd": "git -C /repo status --short"}),
            "Chunk ID: abc\nWall time: 0.0000 seconds\nProcess exited with code 0\nOutput:\n",
            false,
            8_000,
        );
        req.tools = Some(vec![make_tool("exec_command")]);

        let tier = classify_complexity(&req, &default_config());
        assert_eq!(tier, ComplexityTier::Trivial);
    }

    #[test]
    fn cargo_test_success_tool_result_is_medium() {
        let mut req = tool_result_request(
            "exec_command",
            serde_json::json!({"cmd": "cargo test -q openai"}),
            "running 82 tests\n\ntest result: ok. 82 passed; 0 failed; 0 ignored\nProcess exited with code 0",
            false,
            8_000,
        );
        req.tools = Some(vec![make_tool("exec_command")]);

        let tier = classify_complexity(&req, &default_config());
        assert_eq!(tier, ComplexityTier::Medium);
    }

    #[test]
    fn file_read_tool_result_falls_back_to_weighted_scoring() {
        let mut req = tool_result_request(
            "exec_command",
            serde_json::json!({"cmd": "sed -n '1,220p' src/lib.rs"}),
            "Chunk ID: abc\nProcess exited with code 0\nOutput:\n".to_string()
                + &"fn main() {}\n".repeat(300),
            false,
            8_000,
        );
        req.tools = Some(vec![make_tool("exec_command")]);

        let tier = classify_complexity(&req, &default_config());
        assert_eq!(tier, ComplexityTier::Complex);
    }

    // ── 13b. Multi-result aggregation ──

    #[test]
    fn multiple_trivial_tool_results_stay_trivial() {
        let req = multi_tool_result_request(
            &[
                (
                    "exec_command",
                    serde_json::json!({"cmd": "git -C /repo status --short"}),
                    "Process exited with code 0\n",
                    false,
                ),
                (
                    "Bash",
                    serde_json::json!({"command": "pwd"}),
                    "/repo\nProcess exited with code 0",
                    false,
                ),
            ],
            8_000,
        );
        assert_eq!(
            classify_complexity(&req, &default_config()),
            ComplexityTier::Trivial
        );
    }

    #[test]
    fn mixed_trivial_and_test_tool_results_escalate_to_medium() {
        let req = multi_tool_result_request(
            &[
                (
                    "exec_command",
                    serde_json::json!({"cmd": "git status --short"}),
                    "Process exited with code 0",
                    false,
                ),
                (
                    "exec_command",
                    serde_json::json!({"cmd": "cargo test -q"}),
                    "test result: ok. 5 passed; 0 failed\nProcess exited with code 0",
                    false,
                ),
            ],
            8_000,
        );
        assert_eq!(
            classify_complexity(&req, &default_config()),
            ComplexityTier::Medium
        );
    }

    #[test]
    fn medium_then_trivial_tool_results_do_not_downgrade() {
        // A trivial result arriving after a medium one must keep the aggregate at
        // the highest tier seen — never pull it back down to trivial.
        let req = multi_tool_result_request(
            &[
                (
                    "exec_command",
                    serde_json::json!({"cmd": "cargo nextest run"}),
                    "test result: ok\nProcess exited with code 0",
                    false,
                ),
                (
                    "exec_command",
                    serde_json::json!({"cmd": "git status --short"}),
                    "Process exited with code 0",
                    false,
                ),
            ],
            8_000,
        );
        assert_eq!(
            classify_complexity(&req, &default_config()),
            ComplexityTier::Medium
        );
    }

    #[test]
    fn error_in_later_tool_result_makes_turn_complex() {
        let req = multi_tool_result_request(
            &[
                (
                    "exec_command",
                    serde_json::json!({"cmd": "git status --short"}),
                    "Process exited with code 0",
                    false,
                ),
                (
                    "Read",
                    serde_json::json!({"file_path": "/missing"}),
                    "File does not exist.",
                    true,
                ),
            ],
            100,
        );
        assert_eq!(
            classify_complexity(&req, &default_config()),
            ComplexityTier::Complex
        );
    }

    // ── 13c. Command variants & fallback branches ──

    #[test]
    fn simple_status_command_variants_are_trivial() {
        let ok = "Process exited with code 0\n";
        // Exercises both exec aliases and the `command` input key (vs `cmd`),
        // plus each recognized status/metadata command.
        let cases = [
            ("Bash", "pwd"),
            ("shell", "date"),
            ("functions.exec_command", "git -C /r branch --show-current"),
            ("bash", "git rev-parse --show-toplevel"),
        ];
        for (tool, cmd) in cases {
            let mut req = tool_result_request(
                tool,
                serde_json::json!({ "command": cmd }),
                ok,
                false,
                8_000,
            );
            req.tools = Some(vec![make_tool(tool)]);
            assert_eq!(
                classify_complexity(&req, &default_config()),
                ComplexityTier::Trivial,
                "command `{cmd}` via `{tool}` should be trivial"
            );
        }
    }

    #[test]
    fn cargo_nextest_success_tool_result_is_medium() {
        let mut req = tool_result_request(
            "exec_command",
            serde_json::json!({"cmd": "cargo nextest run -p grob"}),
            "120 tests run: 120 passed, 0 failed\ntest result: ok\nProcess exited with code 0",
            false,
            8_000,
        );
        req.tools = Some(vec![make_tool("exec_command")]);
        assert_eq!(
            classify_complexity(&req, &default_config()),
            ComplexityTier::Medium
        );
    }

    #[test]
    fn tool_result_with_orphan_id_falls_back_to_weighted_scoring() {
        let mut req = tool_result_request(
            "exec_command",
            serde_json::json!({"cmd": "git status --short"}),
            "Process exited with code 0\nOutput:\n".to_string() + &"context line\n".repeat(300),
            false,
            8_000,
        );
        // Orphan the result: rename the tool_use id so find_tool_use returns None.
        if let MessageContent::Blocks(blocks) = &mut req.messages[1].content {
            if let Some(ContentBlock::Known(KnownContentBlock::ToolUse { id, .. })) =
                blocks.first_mut()
            {
                *id = "unrelated_id".to_string();
            }
        }
        req.tools = Some(vec![make_tool("exec_command")]);
        // A non-error, exit-0 result can only reach Complex via the weighted
        // scorer, so this proves the override declined.
        assert_eq!(
            classify_complexity(&req, &default_config()),
            ComplexityTier::Complex
        );
    }

    #[test]
    fn nonempty_text_alongside_tool_results_falls_back() {
        let mut req = tool_result_request(
            "exec_command",
            serde_json::json!({"cmd": "git status --short"}),
            "Process exited with code 0\nOutput:\n".to_string() + &"context line\n".repeat(300),
            false,
            8_000,
        );
        // A non-empty text block makes the turn no longer pure tool-results, so
        // the downgrade declines and defers to the weighted scorer.
        if let MessageContent::Blocks(blocks) = &mut req.messages[2].content {
            blocks.insert(
                0,
                ContentBlock::Known(KnownContentBlock::Text {
                    text: "Now summarize what changed.".to_string(),
                    cache_control: None,
                }),
            );
        }
        req.tools = Some(vec![make_tool("exec_command")]);
        assert_eq!(
            classify_complexity(&req, &default_config()),
            ComplexityTier::Complex
        );
    }

    // ── predicate unit tests ──
    //
    // The classification-level tests above exercise these helpers only through
    // their happy path, which lets a flipped `&&`/`||`/`==` inside a predicate
    // survive (a mutation-testing gap on `classify.rs`). These tests pin each
    // boolean operand independently: every case holds all but one condition
    // true, so flipping any single operator changes the result.

    #[test]
    fn is_task_create_success_requires_every_condition() {
        let input = serde_json::Value::Null;
        let r = |name| ToolUseRef {
            name,
            input: &input,
        };

        assert!(is_task_create_success(
            r("TaskCreate"),
            "Task #3 created successfully"
        ));
        // Wrong tool name — else identical.
        assert!(!is_task_create_success(
            r("TaskUpdate"),
            "Task #3 created successfully"
        ));
        // Missing the "Task #" prefix — else identical.
        assert!(!is_task_create_success(
            r("TaskCreate"),
            "Item created successfully"
        ));
        // Missing the " created successfully" phrase — else identical.
        assert!(!is_task_create_success(r("TaskCreate"), "Task #3 deleted"));
    }

    #[test]
    fn is_git_status_command_matches_only_git_status_and_diff_check() {
        assert!(is_git_status_command("git status --short"));
        assert!(is_git_status_command("git -C /r status --short -uno"));
        assert!(is_git_status_command("git diff --check"));
        assert!(is_git_status_command("git diff --check -- src"));
        // Right suffix, wrong program — the leading "git " guard must hold.
        assert!(!is_git_status_command("hg status --short"));
        // "git " program, but neither status --short nor diff --check.
        assert!(!is_git_status_command("git log --oneline"));
    }

    #[test]
    fn is_git_metadata_command_matches_only_branch_and_toplevel() {
        assert!(is_git_metadata_command("git branch --show-current"));
        assert!(is_git_metadata_command("git -C /r branch --show-current"));
        assert!(is_git_metadata_command("git rev-parse --show-toplevel"));
        assert!(is_git_metadata_command(
            "git -C /r rev-parse --show-toplevel"
        ));
        // Right suffix, wrong program.
        assert!(!is_git_metadata_command("jj branch --show-current"));
        // "git " program, unrelated subcommand.
        assert!(!is_git_metadata_command("git remote -v"));
    }

    #[test]
    fn is_short_success_needs_both_short_and_zero_exit() {
        assert!(is_short_success("Process exited with code 0"));
        // Short but non-zero exit — the exit-code guard must hold.
        assert!(!is_short_success("Process exited with code 1"));
        // Zero exit but over the byte cap — the length guard must hold.
        let long = "x".repeat(SHORT_SUCCESS_MAX_BYTES + 1);
        assert!(!is_short_success(&long));
        assert!(is_short_success(&"x".repeat(SHORT_SUCCESS_MAX_BYTES)));
    }

    #[test]
    fn is_successful_test_command_needs_test_cmd_short_zero_and_ok_marker() {
        let ok = "test result: ok\nProcess exited with code 0";
        assert!(is_successful_test_command("cargo test", ok));
        assert!(is_successful_test_command(
            "cargo nextest run -p grob",
            "120 passed, 0 failed\nProcess exited with code 0"
        ));
        // Not a test command — else identical.
        assert!(!is_successful_test_command("cargo build", ok));
        // Over the byte cap — else identical.
        let long = format!("test result: ok\n{}", "x".repeat(TEST_OUTPUT_MAX_BYTES));
        assert!(!is_successful_test_command("cargo test", &long));
        // Non-zero exit — else identical.
        assert!(!is_successful_test_command(
            "cargo test",
            "test result: ok\nProcess exited with code 101"
        ));
        // No success marker at all — else identical.
        assert!(!is_successful_test_command(
            "cargo test",
            "running 5 tests\nProcess exited with code 0"
        ));
    }

    #[test]
    fn exit_code_after_parses_signed_integers() {
        // Zero and positive.
        assert_eq!(exit_code_after("Exit code: 0", "Exit code: "), Some(0));
        assert_eq!(exit_code_after("Exit code: 12", "Exit code: "), Some(12));
        // Negative — the `idx == 0 && ch == '-'` sign branch must accept it.
        assert_eq!(exit_code_after("Exit code: -5", "Exit code: "), Some(-5));
        // A leading non-digit, non-'-' character yields nothing — this pins the
        // sign condition to `== 0 && == '-'` rather than any looser form.
        assert_eq!(exit_code_after("Exit code: +5", "Exit code: "), None);
        assert_eq!(exit_code_after("Exit code: x5", "Exit code: "), None);
        // Marker absent.
        assert_eq!(exit_code_after("all good", "Exit code: "), None);
        // A '-' anywhere but the first position is not a sign.
        assert_eq!(exit_code_after("Exit code: 1-2", "Exit code: "), Some(1));
    }

    #[test]
    fn has_nonzero_exit_code_reads_both_markers() {
        assert!(has_nonzero_exit_code("Process exited with code 1"));
        assert!(has_nonzero_exit_code("Exit code: 137"));
        assert!(has_nonzero_exit_code("Exit code: -1"));
        // Exit 0 is not a failure.
        assert!(!has_nonzero_exit_code("Process exited with code 0"));
        // No exit-code marker present at all.
        assert!(!has_nonzero_exit_code("still running"));
    }

    // ── helpers ──

    fn tool_result_request(
        tool_name: &str,
        input: serde_json::Value,
        result: impl Into<String>,
        is_error: bool,
        max_tokens: u32,
    ) -> CanonicalRequest {
        CanonicalRequest {
            model: "test-model".to_string(),
            messages: vec![
                Message {
                    role: "user".to_string(),
                    content: MessageContent::Text("Run the next step".to_string()),
                },
                Message {
                    role: "assistant".to_string(),
                    content: MessageContent::Blocks(vec![ContentBlock::Known(
                        KnownContentBlock::ToolUse {
                            id: "tool_1".to_string(),
                            name: tool_name.to_string(),
                            input,
                        },
                    )]),
                },
                Message {
                    role: "user".to_string(),
                    content: MessageContent::Blocks(vec![ContentBlock::Known(
                        KnownContentBlock::ToolResult {
                            tool_use_id: "tool_1".to_string(),
                            content: ToolResultContent::Text(result.into()),
                            is_error,
                            cache_control: None,
                        },
                    )]),
                },
            ],
            max_tokens,
            thinking: None,
            temperature: None,
            top_p: None,
            top_k: None,
            stop_sequences: None,
            stream: None,
            metadata: None,
            system: None,
            tools: None,
            tool_choice: None,
            extensions: Default::default(),
        }
    }

    /// Builds a single user turn carrying several tool results, each linked to a
    /// matching assistant tool_use (`tool_1`, `tool_2`, …).
    fn multi_tool_result_request(
        steps: &[(&str, serde_json::Value, &str, bool)],
        max_tokens: u32,
    ) -> CanonicalRequest {
        let tool_uses = steps
            .iter()
            .enumerate()
            .map(|(i, (name, input, _, _))| {
                ContentBlock::Known(KnownContentBlock::ToolUse {
                    id: format!("tool_{}", i + 1),
                    name: (*name).to_string(),
                    input: input.clone(),
                })
            })
            .collect();
        let tool_results = steps
            .iter()
            .enumerate()
            .map(|(i, (_, _, result, is_error))| {
                ContentBlock::Known(KnownContentBlock::ToolResult {
                    tool_use_id: format!("tool_{}", i + 1),
                    content: ToolResultContent::Text((*result).to_string()),
                    is_error: *is_error,
                    cache_control: None,
                })
            })
            .collect();
        CanonicalRequest {
            model: "test-model".to_string(),
            messages: vec![
                Message {
                    role: "user".to_string(),
                    content: MessageContent::Text("Run the next steps".to_string()),
                },
                Message {
                    role: "assistant".to_string(),
                    content: MessageContent::Blocks(tool_uses),
                },
                Message {
                    role: "user".to_string(),
                    content: MessageContent::Blocks(tool_results),
                },
            ],
            max_tokens,
            thinking: None,
            temperature: None,
            top_p: None,
            top_k: None,
            stop_sequences: None,
            stream: None,
            metadata: None,
            system: None,
            tools: Some(vec![make_tool("Read"), make_tool("exec_command")]),
            tool_choice: None,
            extensions: Default::default(),
        }
    }

    fn make_tool(name: &str) -> Tool {
        Tool {
            r#type: Some("function".to_string()),
            name: Some(name.to_string()),
            description: Some("A test tool".to_string()),
            input_schema: None,
        }
    }
}
