//! Log, trace, error, metric, receipt, and Enricher-input redaction layer
//! (`SEC-041`, `SEC-042`, `INV-15`, `TM-18`, `ADR-034`).
//!
//! Secrets are protected by type ([`super::SecretString`] / [`super::SecretBytes`] format as
//! `***`), by exact registered value ([`Redactor::register_secret`]), and by the finite
//! `ADR-034` pattern set:
//! 1. PEM private-key blocks (`-----BEGIN ... PRIVATE/SECRET KEY-----` .. `-----END ...-----`).
//! 2. Whole `Authorization` / `Proxy-Authorization` header values.
//! 3. Standalone `Bearer <token68>` (unquoted or quoted).
//! 4. Compact JWS / JWE tokens (3-part JWS, unsecured JWT, 5-part and `dir`-mode JWE).
//! 5. Known token prefixes (`AKIA`, `ASIA`, `ghp_`, `github_pat_`, `gho_`, `ghu_`, `sk-`, `sk_`,
//!    `xoxb-`, `xoxa-`, `xoxp-`, `xoxr-`, `xoxs-`, `AIza`).
//! 6. URL userinfo (`scheme://user:pass@host`).
//! 7. Sensitive-key values in `k=v`, `k: v`, JSON `"k":"v"`, query strings, and
//!    `Cookie` / `Set-Cookie` headers.
//!
//! Every pass is `O(n)`, idempotent (`redact_text(&redact_text(x)) == redact_text(x)`),
//! and fails toward over-redaction (`ADR-034`).

use std::borrow::Cow;
use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex, PoisonError, RwLock};

use super::automaton::CompiledSecretAutomaton;
use super::secret::SecretString;

/// Canonical replacement token emitted whenever secret material is scrubbed (`SEC-041`).
pub const REDACTED_TOKEN: &str = "***";

/// Maximum exact secret entries (including encoded variants) retained by a [`Redactor`].
const MAX_REGISTERED_SECRETS: usize = 4096;

const SENSITIVE_KEY_NAMES: &[&str] = &[
    "proxy-authorization",
    "authorization",
    "set-cookie",
    "cookie",
    "x-goog-api-key",
    "x-api-key",
    "api_key",
    "api-key",
    "apikey",
    "access_token",
    "refresh_token",
    "id_token",
    "bearer_token",
    "client_secret",
    "private_key",
    "secret_key",
    "password",
    "passwd",
    "secret",
    "token",
];

const WHOLE_HEADER_KEYS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
];
const PEM_BEGIN_LOWER: &str = "-----begin ";
const PEM_END_LOWER: &str = "-----end ";

const TOKEN_PREFIXES: &[(&str, usize)] = &[
    ("AKIA", 20),
    ("ASIA", 20),
    ("ghp_", 16),
    ("github_pat_", 20),
    ("gho_", 16),
    ("ghu_", 16),
    ("sk-", 16),
    ("sk_", 16),
    ("xoxb-", 16),
    ("xoxa-", 16),
    ("xoxp-", 16),
    ("xoxr-", 16),
    ("xoxs-", 16),
    ("AIza", 24),
];

/// Stateful + pattern-based secret redactor protecting logs, traces, errors, metrics,
/// receipts, and model inputs (`SEC-041`, `SEC-042`, `INV-15`, `ADR-034`, `OPT-008`).
///
/// Exact registered secrets are compiled into an immutable [`CompiledSecretAutomaton`] inside
/// [`Self::register_secret`]. Read paths (`redact_text`, `redact_registered_secrets`) take a
/// short `RwLock::read` guard solely to clone the `Arc<CompiledSecretAutomaton>` and release the
/// lock immediately before running the lock-free scan (zero lock held during scanning or across
/// `.await`, zero per-call `Vec<&str>` allocation or sorting, and zero `Cargo.lock` churn because
/// `gap-sec` avoids adding an `arc-swap` dependency entry).
pub struct Redactor {
    registered_secrets: Mutex<VecDeque<SecretString>>,
    automaton: RwLock<Option<Arc<CompiledSecretAutomaton>>>,
}

impl Default for Redactor {
    fn default() -> Self {
        Self {
            registered_secrets: Mutex::new(VecDeque::new()),
            automaton: RwLock::new(Some(Arc::new(CompiledSecretAutomaton::empty()))),
        }
    }
}

impl std::fmt::Debug for Redactor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let count = self
            .registered_secrets
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len();
        f.debug_struct("Redactor")
            .field("registered_secret_count", &count)
            .finish()
    }
}

impl Redactor {
    /// Creates an empty [`Redactor`] with the `ADR-034` structural secret detectors enabled.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers an exact secret string (plus URL-encoded and JSON-escaped variants) so every
    /// occurrence is masked even if it does not match a built-in pattern (`SEC-041`, `INV-15`).
    ///
    /// Bounded to `MAX_REGISTERED_SECRETS` entries (FIFO eviction of oldest entries). Rebuilds the
    /// immutable [`CompiledSecretAutomaton`] at most once per call, only when the set changes.
    pub fn register_secret(&self, secret: &SecretString) {
        let raw = secret.expose_secret();
        if raw.is_empty() || REDACTED_TOKEN.contains(raw) {
            return;
        }
        let mut guard = self
            .registered_secrets
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut changed = push_bounded_secret(&mut guard, raw);
        let pct_upper = percent_encode_secret(raw, true);
        if pct_upper != raw {
            changed |= push_bounded_secret(&mut guard, &pct_upper);
        }
        let pct_lower = percent_encode_secret(raw, false);
        if pct_lower != raw && pct_lower != pct_upper {
            changed |= push_bounded_secret(&mut guard, &pct_lower);
        }
        let json_esc = json_escape_secret(raw);
        if json_esc != raw {
            changed |= push_bounded_secret(&mut guard, &json_esc);
        }
        if !changed {
            return;
        }
        let next =
            CompiledSecretAutomaton::try_build(guard.iter().map(SecretString::expose_secret))
                .map(Arc::new);
        let mut ac_guard = self
            .automaton
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        *ac_guard = next;
    }

    /// Scrubs registered secrets and `ADR-034` pattern-matched credentials from free text
    /// (`SEC-041`, `OPT-008`).
    ///
    /// Built-in structural secret detectors run BEFORE exact registered-secret replacement so a
    /// short registered secret that appears as a substring inside a structured token (e.g.
    /// `sk-123456abcdef9876543210` with `"123456"` registered) cannot break token prefix scanning
    /// and leave a suffix unredacted. Exact replacement runs lock-free against a cloned immutable
    /// [`CompiledSecretAutomaton`] snapshot.
    #[must_use]
    pub fn redact_text(&self, input: &str) -> String {
        if input.is_empty() {
            return String::new();
        }
        let s = scrub_builtin_patterns_cow(input);
        let automaton = self.pin_automaton();
        let after_exact = match &automaton {
            Some(ac) => ac.replace_all_cow(s.as_ref(), REDACTED_TOKEN),
            None => Cow::Owned(self.redact_exact_scalar(s.as_ref())),
        };
        let replaced_exact = matches!(after_exact, Cow::Owned(_))
            && (automaton.is_some() || after_exact.as_ref() != s.as_ref());
        let mut current = match after_exact {
            Cow::Borrowed(_) => s.into_owned(),
            Cow::Owned(owned) => owned,
        };
        if replaced_exact {
            let after_patterns = scrub_builtin_patterns_cow(&current);
            if matches!(after_patterns, Cow::Owned(_)) && after_patterns.as_ref() != current {
                current = match &automaton {
                    Some(ac) => ac
                        .replace_all_cow(after_patterns.as_ref(), REDACTED_TOKEN)
                        .into_owned(),
                    None => self.redact_exact_scalar(after_patterns.as_ref()),
                };
            }
        }
        current
    }

    /// Executes the pre-M21 scalar redaction baseline (no byte-class precheck, per-call sort and
    /// `str::replace` loop) for parity testing and `gapbench` comparisons (`OPT-008`).
    #[must_use]
    pub fn redact_text_scalar_baseline(&self, input: &str) -> String {
        let mut s = scrub_builtin_patterns_unfiltered(input);
        let mut replaced_exact = false;
        let guard = self
            .registered_secrets
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut needles: Vec<&str> = guard
            .iter()
            .map(SecretString::expose_secret)
            .filter(|n| !n.is_empty())
            .collect();
        needles.sort_unstable_by_key(|n| std::cmp::Reverse(n.len()));
        for needle in &needles {
            if s.contains(*needle) {
                s = s.replace(*needle, REDACTED_TOKEN);
                replaced_exact = true;
            }
        }
        if replaced_exact {
            let after_patterns = scrub_builtin_patterns_unfiltered(&s);
            if after_patterns != s {
                s = after_patterns;
                for needle in &needles {
                    if s.contains(*needle) {
                        s = s.replace(*needle, REDACTED_TOKEN);
                    }
                }
            }
        }
        s
    }

    /// Redacts `input` using either the lock-free [`CompiledSecretAutomaton`] (`true`) or the
    /// scalar baseline (`false`) (`OPT-008`).
    #[must_use]
    pub fn redact_with_automaton_enabled(&self, input: &str, use_automaton: bool) -> String {
        if use_automaton {
            self.redact_text(input)
        } else {
            self.redact_text_scalar_baseline(input)
        }
    }

    #[inline]
    fn pin_automaton(&self) -> Option<Arc<CompiledSecretAutomaton>> {
        self.automaton
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .map(Arc::clone)
    }

    fn redact_exact_scalar(&self, input: &str) -> String {
        let guard = self
            .registered_secrets
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if guard.is_empty() || input.is_empty() {
            return input.to_owned();
        }
        let mut needles: Vec<&str> = guard
            .iter()
            .map(SecretString::expose_secret)
            .filter(|n| !n.is_empty())
            .collect();
        if needles.is_empty() {
            return input.to_owned();
        }
        needles.sort_unstable_by_key(|n| std::cmp::Reverse(n.len()));
        let mut out = input.to_owned();
        for needle in needles {
            if out.contains(needle) {
                out = out.replace(needle, REDACTED_TOKEN);
            }
        }
        out
    }

    /// Returns `true` iff `input` is not a fixed point of [`Self::redact_text`] (`SEC-041`, `ADR-034`).
    #[must_use]
    pub fn contains_secret_pattern(&self, input: &str) -> bool {
        self.redact_text(input) != input
    }

    /// Scrubs a single log line prior to emission (`SEC-041`, `INV-15`).
    #[must_use]
    pub fn redact_log(&self, line: &str) -> String {
        self.redact_text(line)
    }

    /// Scrubs an error message prior to wrapping in `GapError` or RPC responses (`SEC-041`, `INV-15`).
    #[must_use]
    pub fn redact_error_message(&self, msg: &str) -> String {
        self.redact_text(msg)
    }

    /// Scrubs OpenTelemetry span attributes (`SEC-041`, `INV-15`).
    #[must_use]
    pub fn redact_trace_attributes(
        &self,
        attrs: &BTreeMap<String, String>,
    ) -> BTreeMap<String, String> {
        self.redact_map(attrs)
    }

    /// Scrubs metric label maps (`SEC-041`, `INV-15`).
    #[must_use]
    pub fn redact_metric_labels(
        &self,
        labels: &BTreeMap<String, String>,
    ) -> BTreeMap<String, String> {
        self.redact_map(labels)
    }

    /// Sanitizes and UTF-8-boundary caps untrusted text before sending to Enricher / model
    /// providers (`SEC-042`, `INV-15`).
    #[must_use]
    pub fn sanitize_enricher_input(&self, raw: &str, max_bytes: usize) -> String {
        let redacted = self.redact_text(raw);
        if redacted.len() <= max_bytes {
            return redacted;
        }
        let mut end = max_bytes;
        while end > 0 && !redacted.is_char_boundary(end) {
            end -= 1;
        }
        redacted[..end].to_owned()
    }

    /// Scrubs ONLY exact registered secret values while preserving benign data strings
    /// (`SEC-041`, `INV-15`, `KI-M8-08`, `OPT-008`).
    #[must_use]
    pub fn redact_registered_secrets(&self, input: &str) -> String {
        if input.is_empty() {
            return String::new();
        }
        match self.pin_automaton() {
            Some(ac) => ac.replace_all_cow(input, REDACTED_TOKEN).into_owned(),
            None => self.redact_exact_scalar(input),
        }
    }

    /// Recursively scrubs exact registered secret values inside JSON string leaves without
    /// altering non-secret user payloads (`SEC-041`, `INV-15`, `KI-M8-08`, `OPT-008`).
    pub fn redact_json_registered_secrets(&self, value: &mut serde_json::Value) {
        let automaton = self.pin_automaton();
        self.redact_json_with_snapshot(value, automaton.as_deref());
    }

    fn redact_json_with_snapshot(
        &self,
        value: &mut serde_json::Value,
        automaton: Option<&CompiledSecretAutomaton>,
    ) {
        match value {
            serde_json::Value::String(s) => match automaton {
                Some(ac) => {
                    if let Cow::Owned(scrubbed) = ac.replace_all_cow(s, REDACTED_TOKEN) {
                        *s = scrubbed;
                    }
                }
                None => {
                    let scrubbed = self.redact_exact_scalar(s);
                    if scrubbed != *s {
                        *s = scrubbed;
                    }
                }
            },
            serde_json::Value::Array(items) => {
                for item in items {
                    self.redact_json_with_snapshot(item, automaton);
                }
            }
            serde_json::Value::Object(map) => {
                for val in map.values_mut() {
                    self.redact_json_with_snapshot(val, automaton);
                }
            }
            serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) => {
            }
        }
    }

    fn redact_map(&self, input: &BTreeMap<String, String>) -> BTreeMap<String, String> {
        input
            .iter()
            .map(|(k, v)| {
                let scrubbed = if is_sensitive_key(k) {
                    REDACTED_TOKEN.to_owned()
                } else {
                    self.redact_text(v)
                };
                (k.clone(), scrubbed)
            })
            .collect()
    }
}

impl gap_core::telemetry::TextRedactor for Redactor {
    fn redact_text(&self, input: &str) -> String {
        self.redact_log(input)
    }
}

fn push_bounded_secret(guard: &mut VecDeque<SecretString>, value: &str) -> bool {
    if value.is_empty() || REDACTED_TOKEN.contains(value) {
        return false;
    }
    if guard.iter().any(|existing| existing.ct_equals(value)) {
        return false;
    }
    while guard.len() >= MAX_REGISTERED_SECRETS {
        guard.pop_front();
    }
    guard.push_back(SecretString::from_slice(value));
    true
}

fn percent_encode_secret(raw: &str, uppercase: bool) -> String {
    let hex_digits = if uppercase {
        b"0123456789ABCDEF"
    } else {
        b"0123456789abcdef"
    };
    let mut out = String::with_capacity(raw.len());
    for &b in raw.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(hex_digits[usize::from(b >> 4)] as char);
            out.push(hex_digits[usize::from(b & 0x0f)] as char);
        }
    }
    out
}

fn json_escape_secret(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let code = c as u32;
                out.push_str(&format!("\\u{code:04x}"));
            }
            c => out.push(c),
        }
    }
    out
}

const HINT_PEM: u8 = 1 << 0;
const HINT_KV: u8 = 1 << 1;
const HINT_BEARER: u8 = 1 << 2;
const HINT_URL_USERINFO: u8 = 1 << 3;
const HINT_JWT: u8 = 1 << 4;
const HINT_TOKEN_PREFIX: u8 = 1 << 5;

/// Single-pass conservative byte-class precheck for the 6 `ADR-034` built-in rules (`OPT-008`).
///
/// Guarantees 0% false negatives: if a bit is clear, the corresponding structural pass cannot
/// possibly alter `input`.
#[inline]
fn builtin_pattern_hints(input: &str) -> u8 {
    let bytes = input.as_bytes();
    let mut hints = 0_u8;
    let mut has_dash = false;
    let mut has_b = false;
    let mut has_colon = false;
    let mut has_at = false;
    let mut has_slash = false;
    let mut dot_count = 0_u8;
    let mut prev = 0_u8;

    for &b in bytes {
        match b {
            b'-' => has_dash = true,
            b'b' | b'B' => has_b = true,
            b'e' | b'E' if prev == b'b' || prev == b'B' => hints |= HINT_BEARER,
            b'=' => hints |= HINT_KV,
            b':' => {
                has_colon = true;
                hints |= HINT_KV;
            }
            b'@' => has_at = true,
            b'/' => has_slash = true,
            b'.' => {
                dot_count = dot_count.saturating_add(1);
                if dot_count >= 2 {
                    hints |= HINT_JWT;
                }
            }
            b'K' | b'S' | b'I' if prev == b'A' => hints |= HINT_TOKEN_PREFIX,
            b'h' | b'i' if prev == b'g' => hints |= HINT_TOKEN_PREFIX,
            b'k' if prev == b's' => hints |= HINT_TOKEN_PREFIX,
            b'o' if prev == b'x' => hints |= HINT_TOKEN_PREFIX,
            _ => {}
        }
        prev = b;
    }

    if has_dash && has_b {
        hints |= HINT_PEM;
    }
    if has_colon && has_at && has_slash {
        hints |= HINT_URL_USERINFO;
    }
    hints
}

fn scrub_builtin_patterns_cow(input: &str) -> Cow<'_, str> {
    let hints = builtin_pattern_hints(input);
    if hints == 0 {
        return Cow::Borrowed(input);
    }
    let mut cur: Cow<'_, str> = Cow::Borrowed(input);
    if (hints & HINT_PEM) != 0 {
        let next = scrub_pem_blocks(cur.as_ref());
        if next != cur.as_ref() {
            cur = Cow::Owned(next);
        }
    }
    if (hints & HINT_KV) != 0 {
        let next = scrub_kv_assignments(cur.as_ref());
        if next != cur.as_ref() {
            cur = Cow::Owned(next);
        }
    }
    if (hints & HINT_BEARER) != 0 {
        let next = scrub_bearer_tokens(cur.as_ref());
        if next != cur.as_ref() {
            cur = Cow::Owned(next);
        }
    }
    if (hints & HINT_URL_USERINFO) != 0 {
        let next = scrub_url_userinfo(cur.as_ref());
        if next != cur.as_ref() {
            cur = Cow::Owned(next);
        }
    }
    if (hints & HINT_JWT) != 0 {
        let next = scrub_jwts(cur.as_ref());
        if next != cur.as_ref() {
            cur = Cow::Owned(next);
        }
    }
    if (hints & HINT_TOKEN_PREFIX) != 0 {
        let next = scrub_known_token_prefixes(cur.as_ref());
        if next != cur.as_ref() {
            cur = Cow::Owned(next);
        }
    }
    cur
}

fn scrub_builtin_patterns_unfiltered(input: &str) -> String {
    let s = scrub_pem_blocks(input);
    let s = scrub_kv_assignments(&s);
    let s = scrub_bearer_tokens(&s);
    let s = scrub_url_userinfo(&s);
    let s = scrub_jwts(&s);
    scrub_known_token_prefixes(&s)
}

/// Returns `true` iff `input` matches any built-in `ADR-034` / `SEC-041` secret pattern.
#[must_use]
pub fn contains_builtin_secret_pattern(input: &str) -> bool {
    matches!(scrub_builtin_patterns_cow(input), Cow::Owned(_))
}

fn is_sensitive_key(key: &str) -> bool {
    let lower = key.trim().to_ascii_lowercase();
    SENSITIVE_KEY_NAMES
        .iter()
        .any(|&cand| lower == cand || lower.ends_with(cand))
}

fn is_word_boundary_before(bytes: &[u8], i: usize) -> bool {
    i == 0 || (!bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'_')
}

fn next_char_len(s: &str, pos: usize) -> usize {
    s[pos..].chars().next().map_or(1, char::len_utf8)
}

// Rule 1: PEM private-key blocks (`ADR-034`)

fn is_pem_label(label: &str) -> bool {
    !label.is_empty()
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b' ' | b'-' | b'_'))
}

fn has_private_pem_marker(lower_text: &str) -> bool {
    lower_text.contains("private key")
        || lower_text.contains("secret key")
        || lower_text.contains("secret-key")
}

fn scrub_pem_blocks(input: &str) -> String {
    const DASHES: &str = "-----";
    let lower = input.to_ascii_lowercase();
    if !lower.contains(PEM_BEGIN_LOWER) {
        return input.to_owned();
    }
    let mut out = String::with_capacity(input.len());
    let mut pos = 0;
    while let Some(rel_start) = lower[pos..].find(PEM_BEGIN_LOWER) {
        let start = pos + rel_start;
        let label_start = start + PEM_BEGIN_LOWER.len();
        let Some(rel_close) = input[label_start..].find(DASHES) else {
            if has_private_pem_marker(&lower[label_start..]) {
                out.push_str(&input[pos..start]);
                out.push_str(REDACTED_TOKEN);
                pos = input.len();
                break;
            }
            out.push_str(&input[pos..label_start]);
            pos = label_start;
            continue;
        };
        let lower_label = &lower[label_start..label_start + rel_close];
        if !is_pem_label(lower_label) || !has_private_pem_marker(lower_label) {
            out.push_str(&input[pos..label_start]);
            pos = label_start;
            continue;
        }
        let after_begin = label_start + rel_close + DASHES.len();
        let block_end = lower[after_begin..]
            .find(PEM_END_LOWER)
            .and_then(|end_rel| {
                let end_label_start = after_begin + end_rel + PEM_END_LOWER.len();
                let end_close_rel = input[end_label_start..].find(DASHES)?;
                is_pem_label(&lower[end_label_start..end_label_start + end_close_rel])
                    .then_some(end_label_start + end_close_rel + DASHES.len())
            })
            .unwrap_or(input.len());
        out.push_str(&input[pos..start]);
        out.push_str(REDACTED_TOKEN);
        pos = block_end;
    }
    out.push_str(&input[pos..]);
    out
}

// Rules 2 & 7: Whole `Authorization`/`Proxy-Authorization`/`Cookie`/`Set-Cookie` headers
// and sensitive-key values in `k=v`, `k: v`, JSON `"k":"v"`, and query strings

fn scan_quoted_value_end(input: &str, quote_pos: usize) -> (usize, bool) {
    let bytes = input.as_bytes();
    let quote = bytes[quote_pos];
    let mut k = quote_pos + 1;
    while k < bytes.len() {
        match bytes[k] {
            b if b == quote => return (k, true),
            b'\r' | b'\n' | b'\0' => return (k, false),
            b'\\' => {
                k += 1;
                if k < bytes.len() && !matches!(bytes[k], b'\r' | b'\n' | b'\0') {
                    k += next_char_len(input, k);
                }
            }
            b if b.is_ascii() => k += 1,
            _ => k += next_char_len(input, k),
        }
    }
    (k, false)
}

fn scan_unquoted_kv_end(input: &str, start: usize) -> usize {
    let bytes = input.as_bytes();
    let mut k = start;
    while k < bytes.len() {
        let b = bytes[k];
        if b.is_ascii() {
            if b.is_ascii_control()
                || matches!(
                    b,
                    b' ' | b',' | b';' | b'&' | b'#' | b')' | b']' | b'}' | b'"' | b'\''
                )
            {
                break;
            }
            k += 1;
        } else {
            let Some(ch) = input[k..].chars().next() else {
                break;
            };
            if ch.is_whitespace() || ch.is_control() {
                break;
            }
            k += ch.len_utf8();
        }
    }
    k
}

fn match_sensitive_key(
    bytes: &[u8],
    lower: &[u8],
    i: usize,
) -> Option<(&'static str, usize, bool)> {
    // Allow identifier, `_`, and `-` prefixes (e.g. `db_password=`, `x-custom-api-key:`).
    for &key in SENSITIVE_KEY_NAMES {
        let kb = key.as_bytes();
        if !lower[i..].starts_with(kb) {
            continue;
        }
        let after = i + kb.len();
        let (key_quoted, mut sep) =
            if bytes.get(after) == Some(&b'\\') && bytes.get(after + 1) == Some(&b'"') {
                (true, after + 2)
            } else if matches!(bytes.get(after), Some(b'"' | b'\'')) {
                (true, after + 1)
            } else {
                (false, after)
            };
        while sep < bytes.len() && matches!(bytes[sep], b' ' | b'\t') {
            sep += 1;
        }
        match bytes.get(sep) {
            Some(b'=') => return Some((key, sep, key_quoted)),
            Some(b':') if !bytes[sep..].starts_with(b"://") => return Some((key, sep, key_quoted)),
            _ => {}
        }
    }
    None
}

fn emit_escaped_quoted_redacted(input: &str, esc_quote_pos: usize, out: &mut String) -> usize {
    let bytes = input.as_bytes();
    out.push_str("\\\"");
    let val_start = esc_quote_pos + 2;
    let mut k = val_start;
    let mut closed = false;
    while k < bytes.len() {
        match bytes[k] {
            b'\r' | b'\n' | b'\0' => break,
            b'\\' => {
                let mut bs = 0_usize;
                while k + bs < bytes.len() && bytes[k + bs] == b'\\' {
                    bs += 1;
                }
                if bytes.get(k + bs) == Some(&b'"') {
                    if bs % 4 == 1 {
                        k = k + bs - 1;
                        closed = true;
                        break;
                    }
                    k += bs + 1;
                } else {
                    k += bs;
                }
            }
            b if b.is_ascii() => k += 1,
            _ => k += next_char_len(input, k),
        }
    }
    if k > val_start {
        out.push_str(REDACTED_TOKEN);
    }
    if closed {
        out.push_str("\\\"");
        k + 2
    } else {
        k
    }
}

fn emit_quoted_redacted(input: &str, quote_pos: usize, out: &mut String) -> usize {
    let quote = input.as_bytes()[quote_pos] as char;
    out.push(quote);
    let (val_end, closed) = scan_quoted_value_end(input, quote_pos);
    if val_end > quote_pos + 1 {
        out.push_str(REDACTED_TOKEN);
    }
    if closed {
        out.push(quote);
        val_end + 1
    } else {
        val_end
    }
}

fn scrub_kv_assignments(input: &str) -> String {
    let lower = input.to_ascii_lowercase();
    let (bytes, lower_bytes) = (input.as_bytes(), lower.as_bytes());
    let mut out = String::with_capacity(input.len());
    let mut i = 0;

    while i < bytes.len() {
        if let Some((key, sep_idx, key_quoted)) = match_sensitive_key(bytes, lower_bytes, i) {
            out.push_str(&input[i..=sep_idx]);
            let mut j = sep_idx + 1;
            while j < bytes.len() && matches!(bytes[j], b' ' | b'\t') {
                out.push(bytes[j] as char);
                j += 1;
            }
            if !key_quoted && bytes[sep_idx] == b':' && WHOLE_HEADER_KEYS.contains(&key) {
                let mut k = j;
                while k < bytes.len() && !matches!(bytes[k], b'\r' | b'\n' | b'\0') {
                    k += next_char_len(input, k);
                }
                let mut val_end = k;
                while val_end > j && matches!(bytes[val_end - 1], b' ' | b'\t') {
                    val_end -= 1;
                }
                if val_end > j {
                    out.push_str(REDACTED_TOKEN);
                }
                out.push_str(&input[val_end..k]);
                i = k;
                continue;
            }
            if bytes.get(j) == Some(&b'\\') && bytes.get(j + 1) == Some(&b'"') {
                i = emit_escaped_quoted_redacted(input, j, &mut out);
                continue;
            }
            if matches!(bytes.get(j), Some(b'"' | b'\'')) {
                i = emit_quoted_redacted(input, j, &mut out);
                continue;
            }
            let mut k = scan_unquoted_kv_end(input, j);
            if k > j
                && lower[j..k].eq_ignore_ascii_case("bearer")
                && let Some(arg_start) = bearer_sep_end(input, k)
            {
                if matches!(bytes.get(arg_start), Some(b'"' | b'\'')) {
                    let (q_end, closed) = scan_quoted_value_end(input, arg_start);
                    let after_q = if closed { q_end + 1 } else { q_end };
                    k = scan_unquoted_kv_end(input, after_q);
                } else {
                    let tok_end = scan_unquoted_kv_end(input, arg_start);
                    if tok_end > arg_start {
                        k = tok_end;
                    }
                }
            }
            if k > j {
                out.push_str(REDACTED_TOKEN);
                i = k;
            } else {
                i = j;
            }
            continue;
        }
        let step = next_char_len(input, i);
        out.push_str(&input[i..i + step]);
        i += step;
    }
    out
}

// Rule 3: Standalone `Bearer <token68>` (`ADR-034`)

fn bearer_sep_end(input: &str, pos: usize) -> Option<usize> {
    let mut k = pos;
    while let Some(ch) = input[k..].chars().next() {
        if ch.is_whitespace() || ch.is_control() {
            k += ch.len_utf8();
        } else {
            break;
        }
    }
    (k > pos).then_some(k)
}

fn scan_bearer_token_end(bytes: &[u8], start: usize) -> usize {
    let mut k = start;
    while k < bytes.len()
        && (bytes[k].is_ascii_alphanumeric()
            || matches!(
                bytes[k],
                b'-' | b'.' | b'_' | b'~' | b'+' | b'/' | b'=' | b'*'
            ))
    {
        k += 1;
    }
    k
}

fn scrub_bearer_tokens(input: &str) -> String {
    let lower = input.to_ascii_lowercase();
    let (bytes, lower_bytes) = (input.as_bytes(), lower.as_bytes());
    let mut out = String::with_capacity(input.len());
    let mut i = 0;

    while i < bytes.len() {
        if lower_bytes[i..].starts_with(b"bearer")
            && is_word_boundary_before(bytes, i)
            && let Some(sep_end) = bearer_sep_end(input, i + 6)
        {
            out.push_str(&input[i..sep_end]);
            if matches!(bytes.get(sep_end), Some(b'"' | b'\'')) {
                i = emit_quoted_redacted(input, sep_end, &mut out);
                continue;
            }
            let tok_end = scan_bearer_token_end(bytes, sep_end);
            if tok_end > sep_end {
                out.push_str(REDACTED_TOKEN);
                i = tok_end;
            } else {
                i = sep_end;
            }
            continue;
        }
        let step = next_char_len(input, i);
        out.push_str(&input[i..i + step]);
        i += step;
    }
    out
}

// Rule 6: URL userinfo `scheme://user:pass@host` (`ADR-034`)

fn scrub_url_userinfo(input: &str) -> String {
    if !input.contains("://") {
        return input.to_owned();
    }
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(scheme_pos) = rest.find("://") {
        let prefix_end = scheme_pos + 3;
        out.push_str(&rest[..prefix_end]);
        let after_scheme = &rest[prefix_end..];
        let auth_end = after_scheme
            .char_indices()
            .find(|&(_, ch)| matches!(ch, '/' | '?' | '#' | '"' | '\'') || ch.is_whitespace())
            .map_or(after_scheme.len(), |(idx, _)| idx);
        let authority = &after_scheme[..auth_end];
        if let Some(at_pos) = authority.rfind('@')
            && at_pos > 0
        {
            out.push_str(REDACTED_TOKEN);
            out.push_str(&authority[at_pos..]);
        } else {
            out.push_str(authority);
        }
        rest = &after_scheme[auth_end..];
    }
    out.push_str(rest);
    out
}

// Rule 4: Compact JWS / JWE tokens (`ADR-034`, `FED-008`, `INV-02`)

fn is_b64url_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b'_'
}

fn is_jose_header_prefix(p: [u8; 2]) -> bool {
    match p[0] {
        b'e' => matches!(p[1], b'w'..=b'z' | b'0'..=b'3'),
        b'I' => matches!(p[1], b'A'..=b'P'),
        b'C' => matches!(p[1], b'Q'..=b'Z' | b'a'..=b'z' | b'0'..=b'3'),
        b'D' => matches!(p[1], b'A'..=b'Z' | b'a'..=b'f'),
        _ => false,
    }
}

fn b64url_val(b: u8) -> Option<u32> {
    match b {
        b'A'..=b'Z' => Some(u32::from(b - b'A')),
        b'a'..=b'z' => Some(u32::from(b - b'a' + 26)),
        b'0'..=b'9' => Some(u32::from(b - b'0' + 52)),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

fn scan_b64url_segment(bytes: &[u8], start: usize, allow_dot_after_pad: bool) -> Option<usize> {
    let mut body_end = start;
    while body_end < bytes.len() && is_b64url_char(bytes[body_end]) {
        body_end += 1;
    }
    if body_end == start {
        return None;
    }
    let mut pad = 0_usize;
    while pad < 2 && bytes.get(body_end + pad) == Some(&b'=') {
        pad += 1;
    }
    if pad > 0 {
        let padded_end = body_end + pad;
        if allow_dot_after_pad && bytes.get(padded_end) == Some(&b'.') {
            return Some(padded_end);
        }
        let next_is_b64 = bytes
            .get(padded_end)
            .is_some_and(|b| is_b64url_char(*b) || *b == b'=');
        if (padded_end - start).is_multiple_of(4) && !next_is_b64 {
            return Some(padded_end);
        }
    }
    Some(body_end)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum JoseState {
    LeadingWs,
    AfterOpenBrace,
    AfterCloseBrace,
    ValidPrefix,
}

fn feed_utf8_byte(rem: &mut u8, lo: &mut u8, hi: &mut u8, b: u8) -> bool {
    if *rem > 0 {
        if b < *lo || b > *hi {
            return false;
        }
        *rem -= 1;
        (*lo, *hi) = (0x80, 0xBF);
        return true;
    }
    (*rem, *lo, *hi) = match b {
        0x00..=0x7F => return true,
        0xC2..=0xDF => (1, 0x80, 0xBF),
        0xE0 => (2, 0xA0, 0xBF),
        0xE1..=0xEC | 0xEE..=0xEF => (2, 0x80, 0xBF),
        0xED => (2, 0x80, 0x9F),
        0xF0 => (3, 0x90, 0xBF),
        0xF1..=0xF3 => (3, 0x80, 0xBF),
        0xF4 => (3, 0x80, 0x8F),
        _ => return false,
    };
    true
}

struct JoseSegScan<'a> {
    bytes: &'a [u8],
    body_end: usize,
    seg_end: usize,
    pad_len: usize,
    bad_prefix_at: [usize; 4],
    bad_utf8_at: [usize; 4],
}

fn check_jose_header_at(ctx: &mut JoseSegScan<'_>, off: usize) -> bool {
    let bytes = ctx.bytes;
    if !is_jose_header_prefix([bytes[off], bytes[off + 1]]) {
        return false;
    }
    let Some(unpadded_len) = ctx.body_end.checked_sub(off) else {
        return false;
    };
    if unpadded_len < 3
        || unpadded_len % 4 == 1
        || (ctx.pad_len > 0 && !(ctx.seg_end - off).is_multiple_of(4))
    {
        return false;
    }
    let rem = off % 4;
    if off + 4 <= ctx.bad_prefix_at[rem] || off + 8 <= ctx.bad_utf8_at[rem] {
        return false;
    }
    let decoded_len = (unpadded_len / 4) * 3
        + match unpadded_len % 4 {
            2 => 1,
            3 => 2,
            _ => 0,
        };
    if decoded_len < 4 && off > 0 && bytes[off - 1].is_ascii_alphanumeric() {
        return false;
    }

    let (mut utf8_rem, mut min_c, mut max_c) = (0_u8, 0x80_u8, 0xBF_u8);
    let (mut state, mut brace_src, mut block_src) = (JoseState::LeadingWs, off, off);
    let (mut p, mut acc, mut bits) = (off, 0_u32, 0_u8);

    while p < ctx.body_end {
        if bits == 0 {
            block_src = p;
        }
        let Some(val) = b64url_val(bytes[p]) else {
            return false;
        };
        p += 1;
        acc = (acc << 6) | val;
        bits += 6;
        if bits < 8 {
            continue;
        }
        bits -= 8;
        let byte = ((acc >> bits) & 0xFF) as u8;
        if !feed_utf8_byte(&mut utf8_rem, &mut min_c, &mut max_c, byte) {
            ctx.bad_utf8_at[rem] = ctx.bad_utf8_at[rem].max(block_src);
            return false;
        }
        match state {
            JoseState::ValidPrefix => {}
            JoseState::LeadingWs if matches!(byte, b'\t'..=b'\r' | b' ') => {}
            JoseState::LeadingWs if byte == b'{' => {
                brace_src = block_src;
                state = JoseState::AfterOpenBrace;
            }
            JoseState::LeadingWs => {
                ctx.bad_prefix_at[rem] = ctx.bad_prefix_at[rem].max(block_src);
                return false;
            }
            JoseState::AfterOpenBrace if matches!(byte, b'\t'..=b'\r' | b' ') => {}
            JoseState::AfterOpenBrace if byte == b'"' => state = JoseState::ValidPrefix,
            JoseState::AfterOpenBrace if byte == b'}' => state = JoseState::AfterCloseBrace,
            JoseState::AfterCloseBrace if matches!(byte, b'\t'..=b'\r' | b' ') => {}
            JoseState::AfterOpenBrace | JoseState::AfterCloseBrace => {
                ctx.bad_prefix_at[rem] = ctx.bad_prefix_at[rem].max(brace_src);
                return false;
            }
        }
    }
    if utf8_rem != 0 {
        ctx.bad_utf8_at[rem] = ctx.bad_utf8_at[rem].max(block_src);
        return false;
    }
    match state {
        JoseState::ValidPrefix => decoded_len >= 4,
        JoseState::AfterCloseBrace => {
            decoded_len >= 4 || off == 0 || !bytes[off - 1].is_ascii_alphanumeric()
        }
        JoseState::LeadingWs | JoseState::AfterOpenBrace => {
            ctx.bad_prefix_at[rem] = ctx.bad_prefix_at[rem].max(ctx.body_end);
            false
        }
    }
}

fn find_jose_header_offset(bytes: &[u8], start: usize, seg_end: usize) -> Option<usize> {
    let mut pad_len = 0_usize;
    while pad_len < 2 && seg_end > start + pad_len && bytes[seg_end - 1 - pad_len] == b'=' {
        pad_len += 1;
    }
    let body_end = seg_end - pad_len;
    if body_end.saturating_sub(start) < 3 {
        return None;
    }
    let mut ctx = JoseSegScan {
        bytes,
        body_end,
        seg_end,
        pad_len,
        bad_prefix_at: [0; 4],
        bad_utf8_at: [0; 4],
    };
    (start..body_end.saturating_sub(2)).find(|&o| check_jose_header_at(&mut ctx, o))
}

fn segment_has_jose_header_inner(seg: &str) -> bool {
    let trimmed = seg.trim_end_matches('=');
    let pad_len = seg.len() - trimmed.len();
    if pad_len > 2 || trimmed.len() < 3 {
        return false;
    }
    let start_min = trimmed
        .bytes()
        .rposition(|b| !is_b64url_char(b))
        .map_or(0, |idx| idx + 1);
    find_jose_header_offset(seg.as_bytes(), start_min, seg.len()).is_some()
}

/// Linear-time, zero-allocation check for whether a compact JOSE header segment starts with or
/// embeds a base64url-encoded JSON object header (`SEC-041`, `FED-008`, `INV-02`).
#[must_use]
pub fn segment_starts_or_embeds_jose_header(seg: &str) -> bool {
    segment_has_jose_header_inner(seg)
        || (seg.contains('=') && seg.split('=').any(segment_has_jose_header_inner))
}

fn find_embedded_jwt_span(s: &str, start_from: usize) -> Option<(usize, usize)> {
    let bytes = s.as_bytes();
    let mut i = start_from;
    while i < bytes.len() {
        let Some(seg_end) = scan_b64url_segment(bytes, i, true) else {
            i += next_char_len(s, i);
            continue;
        };
        if bytes.get(seg_end) == Some(&b'.') {
            let s2_start = seg_end + 1;
            let s2_end_opt = if bytes.get(s2_start) == Some(&b'.') {
                Some(s2_start)
            } else {
                scan_b64url_segment(bytes, s2_start, false)
            };
            let mut matched_end = None;
            if let Some(s2_end) = s2_end_opt
                && bytes.get(s2_end) == Some(&b'.')
            {
                let s3_start = s2_end + 1;
                let is_dir_jwe = s2_end == s2_start;
                if let Some(s3_end) = scan_b64url_segment(bytes, s3_start, false)
                    && bytes.get(s3_end) == Some(&b'.')
                    && s3_end - s3_start >= 2
                    && let Some(s4_end) = scan_b64url_segment(bytes, s3_end + 1, false)
                    && bytes.get(s4_end) == Some(&b'.')
                    && s4_end - (s3_end + 1) >= 2
                    && (is_dir_jwe || s2_end - s2_start >= 2)
                {
                    let s5_start = s4_end + 1;
                    matched_end =
                        Some(scan_b64url_segment(bytes, s5_start, false).unwrap_or(s5_start));
                } else if !is_dir_jwe && s2_end - s2_start >= 2 {
                    matched_end =
                        Some(scan_b64url_segment(bytes, s3_start, false).unwrap_or(s3_start));
                }
            }
            if let Some(jwt_end) = matched_end
                && let Some(off) = find_jose_header_offset(bytes, i, seg_end)
            {
                return Some((off, jwt_end));
            }
        }
        if seg_end < bytes.len() {
            i = seg_end + next_char_len(s, seg_end);
        } else {
            break;
        }
    }
    None
}

fn scrub_jwts(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut pos = 0;
    while let Some((start, end)) = find_embedded_jwt_span(input, pos) {
        out.push_str(&input[pos..start]);
        out.push_str(REDACTED_TOKEN);
        pos = end;
    }
    out.push_str(&input[pos..]);
    out
}

// Rule 5: Known cloud / API token prefixes (`ADR-034`)

fn scrub_known_token_prefixes(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        let mut matched_len = None;
        if is_word_boundary_before(bytes, i) {
            for &(prefix, min_len) in TOKEN_PREFIXES {
                let pb = prefix.as_bytes();
                if bytes[i..].starts_with(pb) {
                    let mut j = i + pb.len();
                    while j < bytes.len()
                        && (bytes[j].is_ascii_alphanumeric()
                            || matches!(bytes[j], b'-' | b'_' | b'~' | b'+' | b'/' | b'='))
                    {
                        j += 1;
                    }
                    if j - i >= min_len {
                        matched_len = Some(j - i);
                        break;
                    }
                }
            }
        }
        if let Some(len) = matched_len {
            out.push_str(REDACTED_TOKEN);
            i += len;
        } else {
            let step = next_char_len(input, i);
            out.push_str(&input[i..i + step]);
            i += step;
        }
    }
    out
}
