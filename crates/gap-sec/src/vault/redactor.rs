//! Log, trace, error, metric, and Enricher-input redaction layer (`SEC-041`, `SEC-042`, `INV-15`, `TM-18`).

use std::collections::BTreeMap;
use std::sync::RwLock;

use super::secret::SecretString;

/// Canonical replacement token emitted whenever secret material is scrubbed (`SEC-041`).
pub const REDACTED_TOKEN: &str = "***";

pub(crate) const SENSITIVE_KEY_NAMES: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "api_key",
    "apikey",
    "api-key",
    "access_token",
    "refresh_token",
    "id_token",
    "client_secret",
    "private_key",
    "password",
    "passwd",
    "secret",
    "secret_key",
    "token",
    "bearer_token",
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

/// Stateful + pattern-based secret redactor protecting logs, traces, errors, metrics, and
/// model inputs (`SEC-041`, `SEC-042`, `INV-15`).
#[derive(Default)]
pub struct Redactor {
    registered_secrets: RwLock<Vec<SecretString>>,
}

impl std::fmt::Debug for Redactor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let count = self.registered_secrets.read().map_or(0, |g| g.len());
        f.debug_struct("Redactor")
            .field("registered_secret_count", &count)
            .finish()
    }
}

impl Redactor {
    /// Creates an empty [`Redactor`] with built-in structural secret detectors enabled.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers an exact secret string (such as a loaded vault credential or canary) so every
    /// occurrence is masked even if it does not match a standard prefix (`SEC-041`, `INV-15`).
    pub fn register_secret(&self, secret: &SecretString) {
        let raw = secret.expose_secret();
        if raw.is_empty() {
            return;
        }
        if let Ok(mut guard) = self.registered_secrets.write()
            && !guard.iter().any(|existing| existing.ct_equals(raw))
        {
            guard.push(secret.duplicate());
            guard.sort_by_key(|a| std::cmp::Reverse(a.expose_secret().len()));
        }
    }

    /// Scrubs registered secrets and pattern-matched credentials from free text (`SEC-041`).
    #[must_use]
    pub fn redact_text(&self, input: &str) -> String {
        let mut s = input.to_owned();
        if let Ok(guard) = self.registered_secrets.read() {
            for sec in guard.iter() {
                let needle = sec.expose_secret();
                if !needle.is_empty() && s.contains(needle) {
                    s = s.replace(needle, REDACTED_TOKEN);
                }
            }
        }
        scrub_builtin_patterns(&s)
    }

    /// Returns `true` if `input` contains any registered secret or built-in `SEC-041`
    /// credential pattern (`Bearer`, PEM private key block, URL userinfo, embedded JWT/JWE,
    /// known cloud/API token prefix, or sensitive `key=value` assignment) (`SEC-041`, `INV-15`).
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

    /// Scrubs OpenTelemetry span attributes: masks sensitive keys unconditionally and scrubs
    /// all attribute values through [`Self::redact_text`] (`SEC-041`, `INV-15`).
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

    fn redact_map(&self, input: &BTreeMap<String, String>) -> BTreeMap<String, String> {
        let mut out = BTreeMap::new();
        for (k, v) in input {
            if is_sensitive_key(k) {
                out.insert(k.clone(), REDACTED_TOKEN.to_owned());
            } else {
                out.insert(k.clone(), self.redact_text(v));
            }
        }
        out
    }
}

fn scrub_builtin_patterns(input: &str) -> String {
    let s = scrub_pem_blocks(input);
    let s = scrub_kv_assignments(&s);
    let s = scrub_bearer_tokens(&s);
    let s = scrub_url_userinfo(&s);
    let s = scrub_jwts(&s);
    scrub_known_token_prefixes(&s)
}

/// Returns `true` if `input` matches any built-in `SEC-041` secret pattern
/// (PEM private key block, `Bearer` token, URL userinfo, embedded JWT/JWE,
/// known cloud/API token prefix, or sensitive `key=value` assignment).
#[must_use]
pub fn contains_builtin_secret_pattern(input: &str) -> bool {
    scrub_builtin_patterns(input) != input
}

fn is_sensitive_key(key: &str) -> bool {
    let lower = key.trim().to_ascii_lowercase();
    SENSITIVE_KEY_NAMES
        .iter()
        .any(|&cand| lower == cand || lower.ends_with(cand))
}

fn is_pem_label(label: &str) -> bool {
    !label.is_empty()
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b' ' | b'-' | b'_'))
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
            out.push_str(&input[pos..start]);
            out.push_str(REDACTED_TOKEN);
            pos = input.len();
            break;
        };
        let label = &input[label_start..label_start + rel_close];
        if !is_pem_label(label) {
            out.push_str(&input[pos..label_start]);
            pos = label_start;
            continue;
        }
        let after_begin = label_start + rel_close + DASHES.len();
        let block_end = if let Some(end_rel) = lower[after_begin..].find(PEM_END_LOWER) {
            let end_label_start = after_begin + end_rel + PEM_END_LOWER.len();
            if let Some(end_close_rel) = input[end_label_start..].find(DASHES) {
                let end_label = &input[end_label_start..end_label_start + end_close_rel];
                if is_pem_label(end_label) {
                    end_label_start + end_close_rel + DASHES.len()
                } else {
                    input.len()
                }
            } else {
                input.len()
            }
        } else {
            input.len()
        };
        out.push_str(&input[pos..start]);
        out.push_str(REDACTED_TOKEN);
        pos = block_end;
    }
    out.push_str(&input[pos..]);
    out
}

pub(crate) fn is_bearer_sep_char(ch: char) -> bool {
    ch.is_whitespace() || ch.is_control()
}

pub(crate) fn bearer_sep_end(s: &str, bytes: &[u8], pos: usize) -> Option<usize> {
    let mut j = pos;
    while let Some(ws) = s[j..].chars().next() {
        if is_bearer_sep_char(ws) {
            j += ws.len_utf8();
        } else {
            break;
        }
    }
    if j > pos {
        let after_hws = skip_json_hws_forward(bytes, j);
        if after_hws > j {
            return Some(after_hws);
        }
        return Some(j);
    }
    let after_hws = skip_json_hws_forward(bytes, pos);
    if after_hws > pos {
        let preceded_by_bs = pos >= 7 && bytes[pos - 7] == b'\\';
        if !preceded_by_bs
            || bytes[after_hws..].starts_with(REDACTED_TOKEN.as_bytes())
            || is_opening_auth_quote(bytes, after_hws)
        {
            return Some(after_hws);
        }
    }
    None
}

pub(crate) enum BearerEqSep {
    NotEq,
    TripleEqEnd(usize),
    AssignValStart(usize),
}

pub(crate) fn classify_bearer_eq_sep(bytes: &[u8], j: usize) -> BearerEqSep {
    if j >= bytes.len() || bytes[j] != b'=' {
        return BearerEqSep::NotEq;
    }
    if bytes.get(j + 1) == Some(&b'=') {
        if bytes.get(j + 2) == Some(&b'=') {
            let mut k = j + 3;
            while k < bytes.len() && bytes[k] == b'=' {
                k += 1;
            }
            return BearerEqSep::TripleEqEnd(k);
        }
        return BearerEqSep::AssignValStart(skip_json_hws_forward(bytes, j + 2));
    }
    BearerEqSep::AssignValStart(skip_json_hws_forward(bytes, j + 1))
}

fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'+' | b'/' | b'=')
}

pub(crate) fn is_trailing_even_backslashes_after_bearer(s: &str, bytes: &[u8], pos: usize) -> bool {
    if pos >= bytes.len() || bytes[pos] != b'\\' {
        return false;
    }
    let bs = count_backslashes(bytes, pos);
    if !bs.is_multiple_of(2) {
        return false;
    }
    let after = pos + bs;
    after == bytes.len()
        || s[after..].chars().next().is_some_and(|ch| {
            is_bearer_sep_char(ch) || matches!(ch, ',' | ';' | '&' | ')' | ']' | '}')
        })
        || (bytes[after] == b'"' && looks_like_json_string_close(bytes, after))
}

pub(crate) fn scan_unquoted_bearer_token_end(s: &str, bytes: &[u8], start: usize) -> usize {
    if start >= bytes.len() || !s.is_char_boundary(start) {
        return start;
    }
    let mut k = start;
    while k < bytes.len() {
        let b = bytes[k];
        if b.is_ascii() {
            if is_bearer_sep_char(b as char)
                || matches!(b, b',' | b';' | b'&' | b')' | b']' | b'}' | b'"' | b'\'')
            {
                break;
            }
            if b == b'\\' {
                if is_json_escaped_string_close(bytes, k)
                    || is_trailing_even_backslashes_after_bearer(s, bytes, k)
                    || skip_json_ws_and_escaped_newlines(bytes, k) > k
                {
                    break;
                }
                let bs = count_backslashes(bytes, k);
                if bs % 2 == 1 && matches!(bytes.get(k + bs), Some(b'"' | b'\'')) {
                    break;
                }
                k += bs;
                continue;
            }
            k += 1;
        } else if let Some(ch) = s[k..].chars().next() {
            if is_bearer_sep_char(ch) {
                break;
            }
            k += ch.len_utf8();
        } else {
            break;
        }
    }
    k
}

fn scrub_bearer_tokens(input: &str) -> String {
    let bytes = input.as_bytes();
    let lower = input.to_ascii_lowercase();
    let lower_bytes = lower.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;

    while i < bytes.len() {
        if i + 6 < lower_bytes.len()
            && lower_bytes[i..].starts_with(b"bearer")
            && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric())
            && let Some(mut j) = bearer_sep_end(input, bytes, i + 6).or_else(|| {
                match classify_bearer_eq_sep(bytes, i + 6) {
                    BearerEqSep::NotEq => None,
                    BearerEqSep::TripleEqEnd(_) | BearerEqSep::AssignValStart(_) => Some(i + 6),
                }
            })
        {
            match classify_bearer_eq_sep(bytes, j) {
                BearerEqSep::NotEq => {}
                BearerEqSep::TripleEqEnd(end) => {
                    out.push_str(&input[i..end]);
                    i = end;
                    continue;
                }
                BearerEqSep::AssignValStart(val_start) => {
                    j = val_start;
                }
            }
            let tok_start = j;
            if j < bytes.len()
                && matches!(bytes[j], b'"' | b'\'')
                && !looks_like_json_string_close(bytes, j)
            {
                let quote = bytes[j];
                let q_tok_start = j + 1;
                let mut q_pos = q_tok_start;
                while q_pos < bytes.len() {
                    let b = bytes[q_pos];
                    if b == quote || matches!(b, b'\r' | b'\n' | b'\0') {
                        break;
                    }
                    if quote == b'\'' && b == b'"' && looks_like_json_string_close(bytes, q_pos) {
                        break;
                    }
                    if b == b'\\' {
                        match step_quoted_value_backslash(bytes, q_pos, quote) {
                            QuotedEscapeStep::Advance(next) => {
                                q_pos = next;
                                continue;
                            }
                            QuotedEscapeStep::Break(stop) => {
                                q_pos = stop;
                                break;
                            }
                        }
                    }
                    q_pos += 1;
                }
                if q_pos < bytes.len() && bytes[q_pos] == quote {
                    let mut after_chain = scan_post_stars_delimited_quotes(bytes, q_pos + 1);
                    after_chain = consume_trailing_special_cred_and_param_tokens(
                        bytes,
                        lower_bytes,
                        after_chain,
                        false,
                    );
                    if after_chain > q_pos + 1 {
                        out.push_str(&input[i..tok_start]);
                        out.push_str(REDACTED_TOKEN);
                        i = after_chain;
                        continue;
                    }
                    if q_pos > q_tok_start && !input[q_tok_start..q_pos].trim().is_empty() {
                        out.push_str(&input[i..q_tok_start]);
                        out.push_str(REDACTED_TOKEN);
                        out.push(quote as char);
                        i = q_pos + 1;
                        continue;
                    }
                    out.push_str(&input[i..=q_pos]);
                    i = q_pos + 1;
                    continue;
                }
                if q_pos > q_tok_start && !input[q_tok_start..q_pos].trim().is_empty() {
                    out.push_str(&input[i..tok_start]);
                    out.push_str(REDACTED_TOKEN);
                    i = q_pos;
                    continue;
                }
            }
            if j < bytes.len()
                && bytes[j] == b'\\'
                && let Some(scan) = scan_quoted_auth_credential_detail(bytes, j)
            {
                let mut after_chain = scan_post_stars_delimited_quotes(bytes, scan.end);
                after_chain = consume_trailing_special_cred_and_param_tokens(
                    bytes,
                    lower_bytes,
                    after_chain,
                    false,
                );
                out.push_str(&input[i..tok_start]);
                out.push_str(REDACTED_TOKEN);
                i = after_chain;
                continue;
            }
            if bytes[j..].starts_with(REDACTED_TOKEN.as_bytes()) {
                let after_redacted = j + REDACTED_TOKEN.len();
                if let Some(end) = scan_after_redacted_token(bytes, after_redacted) {
                    let end = consume_trailing_special_cred_and_param_tokens(
                        bytes,
                        lower_bytes,
                        end,
                        false,
                    );
                    out.push_str(&input[i..tok_start]);
                    out.push_str(REDACTED_TOKEN);
                    i = end;
                    continue;
                }
                let k = scan_unquoted_bearer_token_end(input, bytes, after_redacted);
                if k > after_redacted {
                    let end = consume_trailing_special_cred_and_param_tokens(
                        bytes,
                        lower_bytes,
                        k,
                        false,
                    );
                    out.push_str(&input[i..tok_start]);
                    out.push_str(REDACTED_TOKEN);
                    i = end;
                    continue;
                }
                let after_special = consume_trailing_special_cred_and_param_tokens(
                    bytes,
                    lower_bytes,
                    after_redacted,
                    false,
                );
                if after_special > after_redacted {
                    out.push_str(&input[i..tok_start]);
                    out.push_str(REDACTED_TOKEN);
                    i = after_special;
                    continue;
                }
                out.push_str(&input[i..after_redacted]);
                i = after_redacted;
                continue;
            }
            let kv_k = scan_unquoted_kv_end(bytes, j);
            if kv_k > tok_start && is_auth_param_kv_token(bytes, tok_start, kv_k, "bearer") {
                let end = scan_auth_param_payload(bytes, tok_start);
                if end > tok_start {
                    out.push_str(&input[i..tok_start]);
                    out.push_str(REDACTED_TOKEN);
                    i = end;
                    continue;
                }
            }
            j = scan_unquoted_bearer_token_end(input, bytes, j);
            if j > tok_start {
                j = consume_trailing_special_cred_and_param_tokens(bytes, lower_bytes, j, false);
                out.push_str(&input[i..tok_start]);
                out.push_str(REDACTED_TOKEN);
                i = j;
                continue;
            }
            out.push_str(&input[i..tok_start]);
            i = tok_start;
            continue;
        }
        if let Some(ch) = input[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn scrub_url_userinfo(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;

    while let Some(scheme_pos) = rest.find("://") {
        let prefix_end = scheme_pos + 3;
        out.push_str(&rest[..prefix_end]);
        let after_scheme = &rest[prefix_end..];
        let auth_end = after_scheme
            .find(['/', '?', '#', ' ', '\t', '\r', '\n', '"', '\''])
            .unwrap_or(after_scheme.len());
        let authority = &after_scheme[..auth_end];
        if let Some(at_pos) = authority.rfind('@') {
            out.push_str(REDACTED_TOKEN);
            out.push_str(&authority[at_pos..]);
            rest = &after_scheme[auth_end..];
        } else {
            out.push_str(authority);
            rest = &after_scheme[auth_end..];
        }
    }
    out.push_str(rest);
    out
}

fn is_b64url_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b'_'
}

fn is_jose_header_prefix(prefix: [u8; 2]) -> bool {
    match prefix[0] {
        b'e' => matches!(prefix[1], b'w'..=b'z' | b'0'..=b'3'),
        b'I' => matches!(prefix[1], b'A'..=b'P'),
        b'C' => matches!(prefix[1], b'Q'..=b'Z' | b'a'..=b'z' | b'0'..=b'3'),
        b'D' => matches!(prefix[1], b'A'..=b'Z' | b'a'..=b'f'),
        _ => false,
    }
}

fn scan_jose_header_segment_end(bytes: &[u8], start: usize) -> Option<usize> {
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
        if bytes.get(padded_end) == Some(&b'.') {
            return Some(padded_end);
        }
        let padded_len = padded_end - start;
        let next_is_token_or_eq = bytes
            .get(padded_end)
            .is_some_and(|b| is_b64url_char(*b) || *b == b'=');
        if padded_len.is_multiple_of(4) && !next_is_token_or_eq {
            return Some(padded_end);
        }
    }
    Some(body_end)
}

fn scan_b64url_segment_end(bytes: &[u8], start: usize) -> Option<usize> {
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
        let padded_len = padded_end - start;
        let next_is_token_or_eq = bytes
            .get(padded_end)
            .is_some_and(|b| is_b64url_char(*b) || *b == b'=');
        if padded_len.is_multiple_of(4) && !next_is_token_or_eq {
            return Some(padded_end);
        }
    }
    Some(body_end)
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum HeaderScanState {
    LeadingWs,
    AfterOpenBrace,
    AfterCloseBrace,
    ValidPrefix,
}

struct Utf8StreamValidator {
    rem: u8,
    min_cont: u8,
    max_cont: u8,
}

impl Utf8StreamValidator {
    const fn new() -> Self {
        Self {
            rem: 0,
            min_cont: 0x80,
            max_cont: 0xBF,
        }
    }

    fn feed(&mut self, byte: u8) -> bool {
        if self.rem == 0 {
            match byte {
                0x00..=0x7F => true,
                0xC2..=0xDF => {
                    self.rem = 1;
                    self.min_cont = 0x80;
                    self.max_cont = 0xBF;
                    true
                }
                0xE0 => {
                    self.rem = 2;
                    self.min_cont = 0xA0;
                    self.max_cont = 0xBF;
                    true
                }
                0xE1..=0xEC | 0xEE..=0xEF => {
                    self.rem = 2;
                    self.min_cont = 0x80;
                    self.max_cont = 0xBF;
                    true
                }
                0xED => {
                    self.rem = 2;
                    self.min_cont = 0x80;
                    self.max_cont = 0x9F;
                    true
                }
                0xF0 => {
                    self.rem = 3;
                    self.min_cont = 0x90;
                    self.max_cont = 0xBF;
                    true
                }
                0xF1..=0xF3 => {
                    self.rem = 3;
                    self.min_cont = 0x80;
                    self.max_cont = 0xBF;
                    true
                }
                0xF4 => {
                    self.rem = 3;
                    self.min_cont = 0x80;
                    self.max_cont = 0x8F;
                    true
                }
                _ => false,
            }
        } else {
            if byte < self.min_cont || byte > self.max_cont {
                return false;
            }
            self.rem -= 1;
            self.min_cont = 0x80;
            self.max_cont = 0xBF;
            true
        }
    }

    const fn is_complete(&self) -> bool {
        self.rem == 0
    }
}

struct JoseSegScan<'a> {
    bytes: &'a [u8],
    body_end: usize,
    seg_end: usize,
    pad_len: usize,
    bad_prefix_at: [usize; 4],
    bad_utf8_at: [usize; 4],
}

fn check_embedded_jose_header_at(
    ctx: &mut JoseSegScan<'_>,
    off: usize,
    require_ascii_prefix: bool,
) -> bool {
    let bytes = ctx.bytes;
    let has_ascii_prefix = is_jose_header_prefix([bytes[off], bytes[off + 1]]);
    if !has_ascii_prefix
        && (require_ascii_prefix || !b64url_val(bytes[off]).is_some_and(|v| v >= 32))
    {
        return false;
    }
    let Some(unpadded_len) = ctx.body_end.checked_sub(off) else {
        return false;
    };
    if unpadded_len < 3 || unpadded_len % 4 == 1 {
        return false;
    }
    let total_len = ctx.seg_end - off;
    if ctx.pad_len > 0 && !total_len.is_multiple_of(4) {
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

    let mut utf8 = Utf8StreamValidator::new();
    let mut utf8_buf = [0_u8; 4];
    let mut utf8_len = 0_usize;
    let mut utf8_char_block_src = off;
    let mut state = HeaderScanState::LeadingWs;
    let mut brace_block_src = off;
    let mut p = off;
    let mut acc = 0_u32;
    let mut bits = 0_u8;
    let mut block_src = off;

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
        if bits >= 8 {
            bits -= 8;
            let byte = ((acc >> bits) & 0xFF) as u8;
            if utf8.is_complete() {
                utf8_len = 0;
                utf8_char_block_src = block_src;
            }
            if !utf8.feed(byte) {
                ctx.bad_utf8_at[rem] = ctx.bad_utf8_at[rem].max(block_src);
                return false;
            }
            if state == HeaderScanState::ValidPrefix {
                continue;
            }
            if utf8_len < utf8_buf.len() {
                utf8_buf[utf8_len] = byte;
                utf8_len += 1;
            }
            if !utf8.is_complete() {
                continue;
            }
            if utf8_len > 1 {
                let is_ws = std::str::from_utf8(&utf8_buf[..utf8_len])
                    .ok()
                    .and_then(|chunk| chunk.chars().next())
                    .is_some_and(char::is_whitespace);
                if is_ws {
                    continue;
                }
                match state {
                    HeaderScanState::LeadingWs => {
                        ctx.bad_prefix_at[rem] = ctx.bad_prefix_at[rem].max(utf8_char_block_src);
                    }
                    HeaderScanState::AfterOpenBrace | HeaderScanState::AfterCloseBrace => {
                        ctx.bad_prefix_at[rem] = ctx.bad_prefix_at[rem].max(brace_block_src);
                    }
                    HeaderScanState::ValidPrefix => {}
                }
                return false;
            }
            match state {
                HeaderScanState::LeadingWs => {
                    if matches!(byte, b'\t'..=b'\r' | b' ') {
                        continue;
                    }
                    if byte == b'{' {
                        brace_block_src = block_src;
                        state = HeaderScanState::AfterOpenBrace;
                    } else {
                        ctx.bad_prefix_at[rem] = ctx.bad_prefix_at[rem].max(block_src);
                        return false;
                    }
                }
                HeaderScanState::AfterOpenBrace => {
                    if matches!(byte, b'\t'..=b'\r' | b' ') {
                        continue;
                    }
                    if byte == b'"' {
                        state = HeaderScanState::ValidPrefix;
                    } else if byte == b'}' {
                        state = HeaderScanState::AfterCloseBrace;
                    } else {
                        ctx.bad_prefix_at[rem] = ctx.bad_prefix_at[rem].max(brace_block_src);
                        return false;
                    }
                }
                HeaderScanState::AfterCloseBrace => {
                    if matches!(byte, b'\t'..=b'\r' | b' ') {
                        continue;
                    }
                    ctx.bad_prefix_at[rem] = ctx.bad_prefix_at[rem].max(brace_block_src);
                    return false;
                }
                HeaderScanState::ValidPrefix => {}
            }
        }
    }

    if !utf8.is_complete() {
        ctx.bad_utf8_at[rem] = ctx.bad_utf8_at[rem].max(block_src);
        return false;
    }

    match state {
        HeaderScanState::ValidPrefix => decoded_len >= 4,
        HeaderScanState::AfterCloseBrace => {
            decoded_len >= 4 || off == 0 || !bytes[off - 1].is_ascii_alphanumeric()
        }
        HeaderScanState::LeadingWs | HeaderScanState::AfterOpenBrace => {
            ctx.bad_prefix_at[rem] = ctx.bad_prefix_at[rem].max(ctx.body_end);
            false
        }
    }
}

fn segment_starts_or_embeds_jose_header_inner(seg: &str) -> bool {
    let trimmed = seg.trim_end_matches('=');
    let pad_len = seg.len() - trimmed.len();
    if pad_len > 2 || trimmed.len() < 3 {
        return false;
    }
    let start_min = trimmed
        .bytes()
        .rposition(|b| !is_b64url_char(b))
        .map_or(0, |idx| idx + 1);
    let body_end = trimmed.len();
    if body_end - start_min < 3 {
        return false;
    }
    let mut scan_ctx = JoseSegScan {
        bytes: seg.as_bytes(),
        body_end,
        seg_end: seg.len(),
        pad_len,
        bad_prefix_at: [0_usize; 4],
        bad_utf8_at: [0_usize; 4],
    };
    for off in start_min..body_end.saturating_sub(2) {
        if check_embedded_jose_header_at(&mut scan_ctx, off, off > 0) {
            return true;
        }
    }
    false
}

/// Linear-time, zero-allocation check for whether a compact JOSE header segment starts with or
/// embeds a base64url-encoded JSON object header (`SEC-041`, `FED-008`, `INV-02`).
#[must_use]
pub fn segment_starts_or_embeds_jose_header(seg: &str) -> bool {
    if segment_starts_or_embeds_jose_header_inner(seg) {
        return true;
    }
    if seg.contains('=') {
        for part in seg.split('=') {
            if segment_starts_or_embeds_jose_header_inner(part) {
                return true;
            }
        }
    }
    false
}

pub(crate) fn find_embedded_jwt_span(s: &str, start_from: usize) -> Option<(usize, usize)> {
    let bytes = s.as_bytes();
    let mut i = start_from;
    while i < bytes.len() {
        let Some(seg_end) = scan_jose_header_segment_end(bytes, i) else {
            if let Some(ch) = s[i..].chars().next() {
                i += ch.len_utf8();
            } else {
                break;
            }
            continue;
        };
        if bytes.get(seg_end) == Some(&b'.') {
            let s2_start = seg_end + 1;
            let s2_end_opt = if bytes.get(s2_start) == Some(&b'.') {
                Some(s2_start)
            } else {
                scan_b64url_segment_end(bytes, s2_start)
            };
            let mut matched_end: Option<usize> = None;
            if let Some(s2_end) = s2_end_opt
                && bytes.get(s2_end) == Some(&b'.')
            {
                let s3_start = s2_end + 1;
                let is_dir_jwe = s2_end == s2_start;
                if let Some(s3_end) = scan_b64url_segment_end(bytes, s3_start)
                    && bytes.get(s3_end) == Some(&b'.')
                    && s3_end - s3_start >= 2
                    && let Some(s4_end) = scan_b64url_segment_end(bytes, s3_end + 1)
                    && bytes.get(s4_end) == Some(&b'.')
                    && s4_end - (s3_end + 1) >= 2
                    && (is_dir_jwe || s2_end - s2_start >= 2)
                {
                    // 5-segment RFC 7516 JWE (`h.ek.iv.ct.tag` or `dir`-mode `h..iv.ct.tag`)
                    let s5_start = s4_end + 1;
                    let s5_end = scan_b64url_segment_end(bytes, s5_start).unwrap_or(s5_start);
                    matched_end = Some(s5_end);
                } else if !is_dir_jwe && s2_end - s2_start >= 2 {
                    // 3-segment JWS / unsecured JWT (`h.p.s` or `h.p.`)
                    let s3_end = scan_b64url_segment_end(bytes, s3_start).unwrap_or(s3_start);
                    matched_end = Some(s3_end);
                }
            }
            if let Some(jwt_end) = matched_end {
                let mut pad_len = 0_usize;
                while pad_len < 2 && seg_end > i + pad_len && bytes[seg_end - 1 - pad_len] == b'=' {
                    pad_len += 1;
                }
                let mut scan_ctx = JoseSegScan {
                    bytes,
                    body_end: seg_end - pad_len,
                    seg_end,
                    pad_len,
                    bad_prefix_at: [0_usize; 4],
                    bad_utf8_at: [0_usize; 4],
                };
                for off in i..seg_end.saturating_sub(2) {
                    if check_embedded_jose_header_at(&mut scan_ctx, off, true) {
                        return Some((off, jwt_end));
                    }
                }
            }
        }
        if seg_end < bytes.len() {
            i = seg_end + s[seg_end..].chars().next().map_or(1, char::len_utf8);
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

fn scrub_known_token_prefixes(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;

    while i < bytes.len() {
        let mut matched_len = None;
        for &(prefix, min_len) in TOKEN_PREFIXES {
            let pbytes = prefix.as_bytes();
            if bytes[i..].starts_with(pbytes)
                && (i == 0 || (!bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'_'))
            {
                let mut j = i + pbytes.len();
                while j < bytes.len() && is_token_char(bytes[j]) && bytes[j] != b'.' {
                    j += 1;
                }
                if j - i >= min_len {
                    matched_len = Some(j - i);
                    break;
                }
            }
        }
        if let Some(len) = matched_len {
            out.push_str(REDACTED_TOKEN);
            i += len;
            continue;
        }
        if let Some(ch) = input[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

const HTTP_AUTH_SCHEMES: &[&str] = &[
    "basic",
    "bearer",
    "token",
    "apikey",
    "api-key",
    "api_key",
    "digest",
    "negotiate",
    "ntlm",
    "aws4-hmac-sha256",
    "oauth",
    "hoba",
    "mutual",
    "scram-sha-1",
    "scram-sha-256",
    "vapid",
    "dpop",
    "gnap",
    "concealed",
    "private-token",
    "pat",
    "bot",
];

const MULTI_PARAM_AUTH_SCHEMES: &[&str] = &[
    "digest",
    "aws4-hmac-sha256",
    "oauth",
    "hoba",
    "mutual",
    "scram-sha-1",
    "scram-sha-256",
    "vapid",
];

pub(crate) const AUTH_PROSE_STATUS_WORDS: &[&str] = &[
    "failed",
    "denied",
    "required",
    "missing",
    "granted",
    "succeeded",
    "enabled",
    "disabled",
    "optional",
    "pending",
    "expired",
    "invalid",
    "rejected",
    "allowed",
    "blocked",
    "ok",
    "none",
    "false",
    "true",
];

const AUTH_PROSE_CONNECTOR_WORDS: &[&str] = &[
    "for", "by", "to", "of", "in", "on", "at", "due", "with", "from", "and", "or", "the", "a",
    "an", "is", "was", "are", "has", "not", "be",
];

fn count_backslashes(bytes: &[u8], pos: usize) -> usize {
    let mut bs = 0;
    while pos + bs < bytes.len() && bytes[pos + bs] == b'\\' {
        bs += 1;
    }
    bs
}

fn outer_json_quote_bs_prefix(d_cur: u32) -> usize {
    1_usize.checked_shl(d_cur).map_or(1, |v| v - 1)
}

pub(crate) fn kv_key_end_after_optional_quote(bytes: &[u8], after: usize) -> usize {
    if matches!(bytes.get(after), Some(b'"' | b'\'')) {
        after + 1
    } else if bytes.get(after) == Some(&b'\\') {
        let bs = count_backslashes(bytes, after);
        if bs % 2 == 1 && matches!(bytes.get(after + bs), Some(b'"' | b'\'')) {
            after + bs + 1
        } else {
            after
        }
    } else {
        after
    }
}

pub(crate) fn is_kv_stop_byte(b: u8) -> bool {
    matches!(
        b,
        b' ' | b'\t'
            | b'\r'
            | b'\n'
            | b'\0'
            | b','
            | b';'
            | b'&'
            | b')'
            | b']'
            | b'}'
            | b'"'
            | b'\''
    )
}

fn utf8_char_at(bytes: &[u8], k: usize) -> Option<char> {
    let slice = &bytes[k..(k + 4).min(bytes.len())];
    for len in 1..=slice.len() {
        if let Ok(s) = std::str::from_utf8(&slice[..len]) {
            return s.chars().next();
        }
    }
    None
}

pub(crate) fn is_horizontal_ws_char(ch: char) -> bool {
    ch.is_whitespace()
        && !matches!(
            ch,
            '\r' | '\n' | '\x0B' | '\x0C' | '\u{0085}' | '\u{2028}' | '\u{2029}'
        )
}

pub(crate) fn scan_unquoted_kv_end(bytes: &[u8], start: usize) -> usize {
    let mut k = start;
    while k < bytes.len() && !is_kv_stop_byte(bytes[k]) {
        if bytes[k] == b'\\' {
            let bs = count_backslashes(bytes, k);
            if bs % 2 == 1 && matches!(bytes.get(k + bs), Some(b'"' | b'\'')) {
                break;
            }
            k += bs;
            continue;
        }
        if bytes[k] >= 0x80
            && let Some(ch) = utf8_char_at(bytes, k)
        {
            if is_bearer_sep_char(ch) {
                break;
            }
            k += ch.len_utf8();
            continue;
        }
        k += 1;
    }
    k
}

pub(crate) fn skip_json_hws_forward(bytes: &[u8], mut k: usize) -> usize {
    while k < bytes.len() {
        if matches!(bytes[k], b' ' | b'\t') {
            k += 1;
            continue;
        }
        if bytes[k] == b'\\' {
            let bs = count_backslashes(bytes, k);
            if bs >= 1 && bs.is_power_of_two() && bytes.get(k + bs) == Some(&b't') {
                k += bs + 1;
                continue;
            }
            break;
        }
        if bytes[k] >= 0x80
            && let Some(ch) = utf8_char_at(bytes, k)
            && is_horizontal_ws_char(ch)
        {
            k += ch.len_utf8();
            continue;
        }
        break;
    }
    k
}

fn skip_json_hws_backward(bytes: &[u8], start: usize, mut back: usize) -> usize {
    while back > start {
        if matches!(bytes[back - 1], b' ' | b'\t') {
            back -= 1;
            continue;
        }
        if bytes[back - 1] == b't' && back - 1 > start && bytes[back - 2] == b'\\' {
            let mut bs_start = back - 2;
            while bs_start > 0 && bytes[bs_start - 1] == b'\\' {
                bs_start -= 1;
            }
            if bs_start >= start {
                let bs = (back - 1) - bs_start;
                if bs >= 1 && bs.is_power_of_two() {
                    back = bs_start;
                    continue;
                }
            }
        }
        if bytes[back - 1] >= 0x80 {
            let mut char_start = back - 1;
            while char_start > start && (bytes[char_start] & 0xC0) == 0x80 && back - char_start < 4
            {
                char_start -= 1;
            }
            if let Ok(s) = std::str::from_utf8(&bytes[char_start..back])
                && let Some(ch) = s.chars().next()
                && char_start + ch.len_utf8() == back
                && is_horizontal_ws_char(ch)
            {
                back = char_start;
                continue;
            }
        }
        break;
    }
    back
}

pub(crate) fn scan_unquoted_auth_first_token_end(bytes: &[u8], start: usize) -> usize {
    let mut k = start;
    while k < bytes.len() && !is_kv_stop_byte(bytes[k]) {
        if bytes[k] == b'\\' {
            let bs = count_backslashes(bytes, k);
            if bs % 2 == 1 && matches!(bytes.get(k + bs), Some(b'"' | b'\'')) {
                break;
            }
            if bs >= 1 && bs.is_power_of_two() && bytes.get(k + bs) == Some(&b't') {
                break;
            }
            k += bs;
            continue;
        }
        if bytes[k] >= 0x80
            && let Some(ch) = utf8_char_at(bytes, k)
        {
            if is_bearer_sep_char(ch) {
                break;
            }
            k += ch.len_utf8();
            continue;
        }
        k += 1;
    }
    k
}

fn looks_like_next_http_header(bytes: &[u8], pos: usize) -> bool {
    let mut k = skip_json_hws_forward(bytes, pos);
    let name_start = k;
    while k < bytes.len() && (bytes[k].is_ascii_alphanumeric() || matches!(bytes[k], b'-' | b'_')) {
        k += 1;
    }
    if k <= name_start || bytes.get(k) != Some(&b':') {
        return false;
    }
    let after_colon = k + 1;
    after_colon == bytes.len()
        || skip_json_hws_forward(bytes, after_colon) > after_colon
        || skip_json_ws_and_escaped_newlines(bytes, after_colon) > after_colon
        || (matches!(bytes[after_colon], b'"' | b'\'')
            && looks_like_json_string_close(bytes, after_colon))
        || is_json_escaped_string_close(bytes, after_colon)
}

pub(crate) fn skip_json_ws_and_escaped_newlines(bytes: &[u8], mut k: usize) -> usize {
    while k < bytes.len() {
        if matches!(bytes[k], b' ' | b'\t' | b'\r' | b'\n') {
            k += 1;
            continue;
        }
        if bytes[k] == b'\\' {
            let bs = count_backslashes(bytes, k);
            if bs >= 1
                && bs.is_power_of_two()
                && matches!(bytes.get(k + bs), Some(b'n' | b'r' | b't'))
            {
                k += bs + 1;
                continue;
            }
        }
        break;
    }
    k
}

pub(crate) fn looks_like_json_string_close(bytes: &[u8], quote_pos: usize) -> bool {
    let k = skip_json_ws_and_escaped_newlines(bytes, quote_pos + 1);
    k == bytes.len() || matches!(bytes[k], b',' | b'}' | b']' | b')' | b':')
}

pub(crate) fn is_nested_json_value_terminator(bytes: &[u8], pos: usize) -> bool {
    let k = skip_json_ws_and_escaped_newlines(bytes, pos);
    match bytes.get(k) {
        Some(b'}' | b']') => true,
        Some(b',') => {
            let after_comma = skip_json_ws_and_escaped_newlines(bytes, k + 1);
            scan_quoted_auth_credential_detail(bytes, after_comma).is_some_and(|key_scan| {
                key_scan.closed_cleanly
                    && key_scan.quote == b'"'
                    && bytes.get(skip_json_ws_and_escaped_newlines(bytes, key_scan.end))
                        == Some(&b':')
            })
        }
        _ => false,
    }
}

pub(crate) fn is_json_escaped_string_close(bytes: &[u8], pos: usize) -> bool {
    if pos < bytes.len() && bytes[pos] == b'\\' {
        let bs = count_backslashes(bytes, pos);
        return bs % 2 == 1
            && bytes.get(pos + bs) == Some(&b'"')
            && looks_like_json_string_close(bytes, pos + bs);
    }
    false
}

pub(crate) enum QuotedEscapeStep {
    Advance(usize),
    Break(usize),
}

pub(crate) fn step_quoted_value_backslash(bytes: &[u8], pos: usize, quote: u8) -> QuotedEscapeStep {
    let bs = count_backslashes(bytes, pos);
    let after = pos + bs;
    if after >= bytes.len() {
        return QuotedEscapeStep::Break(after);
    }
    if bs.is_multiple_of(2) {
        return QuotedEscapeStep::Advance(after);
    }
    let next = bytes[after];
    if matches!(next, b'\r' | b'\n' | b'\0') {
        return QuotedEscapeStep::Break(after);
    }
    if quote == b'\'' && next == b'"' && looks_like_json_string_close(bytes, after) {
        let d_cur = (bs + 1).trailing_zeros();
        return QuotedEscapeStep::Break(after.saturating_sub(outer_json_quote_bs_prefix(d_cur)));
    }
    if next.is_ascii() {
        QuotedEscapeStep::Advance(after + 1)
    } else {
        QuotedEscapeStep::Advance(after)
    }
}

fn is_opening_auth_quote(bytes: &[u8], pos: usize) -> bool {
    if pos >= bytes.len() {
        return false;
    }
    if matches!(bytes[pos], b'"' | b'\'') {
        return !looks_like_json_string_close(bytes, pos);
    }
    if bytes[pos] == b'\\' {
        let bs = count_backslashes(bytes, pos);
        return bs % 2 == 1
            && pos + bs < bytes.len()
            && (bytes[pos + bs] == b'\''
                || (bytes[pos + bs] == b'"' && !looks_like_json_string_close(bytes, pos + bs)));
    }
    false
}

fn is_valid_auth_param_name(bytes: &[u8]) -> bool {
    !bytes.is_empty()
        && bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn scan_auth_param_payload(bytes: &[u8], start: usize) -> usize {
    scan_auth_param_payload_ex(bytes, start, false)
}

fn scan_auth_param_payload_ex(bytes: &[u8], start: usize, stop_at_amp: bool) -> usize {
    let mut p = start;
    let mut in_quote: Option<(u8, Option<u32>)> = None;
    while p < bytes.len() {
        let b = bytes[p];
        if let Some((q, esc_depth)) = in_quote {
            if let Some(d_open) = esc_depth {
                if b == b'\\' {
                    let bs = count_backslashes(bytes, p);
                    if p + bs < bytes.len() && bytes[p + bs] == q {
                        if bs.is_multiple_of(2) {
                            p += bs;
                            break;
                        }
                        let d_cur = (bs + 1).trailing_zeros();
                        if d_cur == d_open {
                            p += bs + 1;
                            in_quote = None;
                            continue;
                        }
                        if d_cur < d_open {
                            p += bs - outer_json_quote_bs_prefix(d_cur);
                            break;
                        }
                        p += bs + 1;
                        continue;
                    }
                    if p + bs < bytes.len() {
                        if bs.is_multiple_of(2) {
                            p += bs;
                        } else if matches!(bytes[p + bs], b'\r' | b'\n' | b'\0') {
                            p += bs;
                            break;
                        } else if q == b'\''
                            && bytes[p + bs] == b'"'
                            && looks_like_json_string_close(bytes, p + bs)
                        {
                            let d_cur = (bs + 1).trailing_zeros();
                            p += bs - outer_json_quote_bs_prefix(d_cur);
                            break;
                        } else if bytes[p + bs].is_ascii() {
                            p += bs + 1;
                        } else {
                            p += bs;
                        }
                        continue;
                    }
                    p += bs;
                    break;
                }
                if b == q || matches!(b, b'\r' | b'\n' | b'\0') {
                    break;
                }
                if q == b'\'' && b == b'"' && looks_like_json_string_close(bytes, p) {
                    break;
                }
                p += 1;
                continue;
            }
            if b == b'\\' {
                match step_quoted_value_backslash(bytes, p, q) {
                    QuotedEscapeStep::Advance(next) => {
                        p = next;
                        continue;
                    }
                    QuotedEscapeStep::Break(stop) => {
                        p = stop;
                        break;
                    }
                }
            }
            if b == q {
                in_quote = None;
                p += 1;
                continue;
            }
            if matches!(b, b'\r' | b'\n' | b'\0') {
                break;
            }
            if q == b'\'' && b == b'"' && looks_like_json_string_close(bytes, p) {
                break;
            }
            p += 1;
            continue;
        }
        if matches!(b, b'\r' | b'\n' | b'\0' | b']' | b'}' | b')') || (stop_at_amp && b == b'&') {
            break;
        }
        if b == b'*'
            && bytes[p..].starts_with(REDACTED_TOKEN.as_bytes())
            && let Some(end) = scan_after_redacted_token(bytes, p + REDACTED_TOKEN.len())
        {
            p = end;
            continue;
        }
        if matches!(b, b'"' | b'\'') {
            if is_opening_auth_quote(bytes, p) {
                in_quote = Some((b, None));
                p += 1;
                continue;
            }
            break;
        }
        if b == b'\\' {
            let bs = count_backslashes(bytes, p);
            if bs % 2 == 1 && p + bs < bytes.len() && matches!(bytes[p + bs], b'"' | b'\'') {
                if is_opening_auth_quote(bytes, p) {
                    in_quote = Some((bytes[p + bs], Some((bs + 1).trailing_zeros())));
                    p += bs + 1;
                    continue;
                }
                break;
            }
            if p + bs < bytes.len() {
                if bs.is_multiple_of(2) {
                    p += bs;
                    continue;
                }
                if matches!(bytes[p + bs], b'\r' | b'\n' | b'\0') {
                    p += bs;
                    break;
                }
                if bytes[p + bs].is_ascii() {
                    p += bs + 1;
                } else {
                    p += bs;
                }
                continue;
            }
            p += bs;
            break;
        }
        if matches!(b, b',' | b';') && looks_like_next_http_header(bytes, p + 1) {
            break;
        }
        p += 1;
    }
    skip_json_hws_backward(bytes, start, p)
}

pub(crate) struct QuotedCredentialScan {
    pub end: usize,
    pub quote: u8,
    pub esc_depth: Option<u32>,
    pub closed_cleanly: bool,
    pub open_quote_end: usize,
    pub close_quote_start: usize,
}

pub(crate) fn scan_quoted_auth_credential_detail(
    bytes: &[u8],
    start: usize,
) -> Option<QuotedCredentialScan> {
    if start >= bytes.len() {
        return None;
    }
    if matches!(bytes[start], b'"' | b'\'') {
        if looks_like_json_string_close(bytes, start) {
            return None;
        }
        let quote = bytes[start];
        let open_quote_end = start + 1;
        let mut q_end = open_quote_end;
        while q_end < bytes.len()
            && bytes[q_end] != quote
            && !matches!(bytes[q_end], b'\r' | b'\n' | b'\0')
        {
            if quote == b'\'' && bytes[q_end] == b'"' && looks_like_json_string_close(bytes, q_end)
            {
                return Some(QuotedCredentialScan {
                    end: q_end,
                    quote,
                    esc_depth: None,
                    closed_cleanly: false,
                    open_quote_end,
                    close_quote_start: q_end,
                });
            }
            if bytes[q_end] == b'\\' {
                match step_quoted_value_backslash(bytes, q_end, quote) {
                    QuotedEscapeStep::Advance(next) => {
                        q_end = next;
                    }
                    QuotedEscapeStep::Break(stop) => {
                        return Some(QuotedCredentialScan {
                            end: stop,
                            quote,
                            esc_depth: None,
                            closed_cleanly: false,
                            open_quote_end,
                            close_quote_start: stop,
                        });
                    }
                }
            } else {
                q_end += 1;
            }
        }
        if q_end < bytes.len() && bytes[q_end] == quote {
            return Some(QuotedCredentialScan {
                end: q_end + 1,
                quote,
                esc_depth: None,
                closed_cleanly: true,
                open_quote_end,
                close_quote_start: q_end,
            });
        }
        return Some(QuotedCredentialScan {
            end: q_end,
            quote,
            esc_depth: None,
            closed_cleanly: false,
            open_quote_end,
            close_quote_start: q_end,
        });
    }
    if bytes[start] == b'\\' {
        let bs_open = count_backslashes(bytes, start);
        if bs_open % 2 == 1
            && start + bs_open < bytes.len()
            && matches!(bytes[start + bs_open], b'"' | b'\'')
        {
            let quote = bytes[start + bs_open];
            if quote == b'"' && looks_like_json_string_close(bytes, start + bs_open) {
                return None;
            }
            let d_open = (bs_open + 1).trailing_zeros();
            let open_quote_end = start + bs_open + 1;
            let mut q_end = open_quote_end;
            while q_end < bytes.len() && !matches!(bytes[q_end], b'\r' | b'\n' | b'\0') {
                if bytes[q_end] == b'\\' {
                    let bs = count_backslashes(bytes, q_end);
                    if q_end + bs < bytes.len() && bytes[q_end + bs] == quote {
                        if bs.is_multiple_of(2) {
                            let end = q_end + bs;
                            return Some(QuotedCredentialScan {
                                end,
                                quote,
                                esc_depth: Some(d_open),
                                closed_cleanly: false,
                                open_quote_end,
                                close_quote_start: end,
                            });
                        }
                        let d_cur = (bs + 1).trailing_zeros();
                        if d_cur == d_open {
                            let end = q_end + bs + 1;
                            let close_quote_start =
                                (q_end + bs).saturating_sub(outer_json_quote_bs_prefix(d_cur));
                            return Some(QuotedCredentialScan {
                                end,
                                quote,
                                esc_depth: Some(d_open),
                                closed_cleanly: true,
                                open_quote_end,
                                close_quote_start,
                            });
                        }
                        if d_cur < d_open {
                            let end =
                                (q_end + bs).saturating_sub(outer_json_quote_bs_prefix(d_cur));
                            return Some(QuotedCredentialScan {
                                end,
                                quote,
                                esc_depth: Some(d_open),
                                closed_cleanly: false,
                                open_quote_end,
                                close_quote_start: end,
                            });
                        }
                        q_end += bs + 1;
                        continue;
                    }
                    if q_end + bs < bytes.len() {
                        if bs.is_multiple_of(2) {
                            q_end += bs;
                        } else if matches!(bytes[q_end + bs], b'\r' | b'\n' | b'\0') {
                            let end = q_end + bs;
                            return Some(QuotedCredentialScan {
                                end,
                                quote,
                                esc_depth: Some(d_open),
                                closed_cleanly: false,
                                open_quote_end,
                                close_quote_start: end,
                            });
                        } else if quote == b'\''
                            && bytes[q_end + bs] == b'"'
                            && looks_like_json_string_close(bytes, q_end + bs)
                        {
                            let d_cur = (bs + 1).trailing_zeros();
                            let end =
                                (q_end + bs).saturating_sub(outer_json_quote_bs_prefix(d_cur));
                            return Some(QuotedCredentialScan {
                                end,
                                quote,
                                esc_depth: Some(d_open),
                                closed_cleanly: false,
                                open_quote_end,
                                close_quote_start: end,
                            });
                        } else if bytes[q_end + bs].is_ascii() {
                            q_end += bs + 1;
                        } else {
                            q_end += bs;
                        }
                        continue;
                    }
                    let end = q_end + bs;
                    return Some(QuotedCredentialScan {
                        end,
                        quote,
                        esc_depth: Some(d_open),
                        closed_cleanly: false,
                        open_quote_end,
                        close_quote_start: end,
                    });
                }
                if bytes[q_end] == quote {
                    return Some(QuotedCredentialScan {
                        end: q_end,
                        quote,
                        esc_depth: Some(d_open),
                        closed_cleanly: false,
                        open_quote_end,
                        close_quote_start: q_end,
                    });
                }
                if quote == b'\''
                    && bytes[q_end] == b'"'
                    && looks_like_json_string_close(bytes, q_end)
                {
                    return Some(QuotedCredentialScan {
                        end: q_end,
                        quote,
                        esc_depth: Some(d_open),
                        closed_cleanly: false,
                        open_quote_end,
                        close_quote_start: q_end,
                    });
                }
                q_end += 1;
            }
            return Some(QuotedCredentialScan {
                end: q_end,
                quote,
                esc_depth: Some(d_open),
                closed_cleanly: false,
                open_quote_end,
                close_quote_start: q_end,
            });
        }
    }
    None
}

pub(crate) fn scan_quoted_auth_credential(bytes: &[u8], start: usize) -> Option<usize> {
    scan_quoted_auth_credential_detail(bytes, start).map(|scan| scan.end)
}

fn is_comma_json_key_entry(bytes: &[u8], delim: u8, scan: &QuotedCredentialScan) -> bool {
    if delim != b',' || !scan.closed_cleanly || scan.quote != b'"' {
        return false;
    }
    let after = skip_json_ws_and_escaped_newlines(bytes, scan.end);
    bytes.get(after) == Some(&b':')
}

fn scan_eq_assign_after_stars(bytes: &[u8], eq_pos: usize) -> Option<usize> {
    if eq_pos < bytes.len() && bytes[eq_pos] == b'=' {
        let mut after_eq = eq_pos + 1;
        if after_eq < bytes.len() && bytes[after_eq] == b'=' {
            after_eq += 1;
        }
        if after_eq < bytes.len() && bytes[after_eq] == b'=' {
            return None;
        }
        after_eq = skip_json_hws_forward(bytes, after_eq);
        if after_eq < bytes.len() {
            if matches!(bytes[after_eq], b'"' | b'\'')
                && looks_like_json_string_close(bytes, after_eq)
            {
                return Some(after_eq);
            }
            if bytes[after_eq] == b'\\' {
                let bs = count_backslashes(bytes, after_eq);
                if bs % 2 == 1
                    && bytes.get(after_eq + bs) == Some(&b'"')
                    && looks_like_json_string_close(bytes, after_eq + bs)
                {
                    return Some(after_eq);
                }
            }
            if let Some(q_end) = scan_quoted_auth_credential(bytes, after_eq) {
                return Some(scan_post_stars_delimited_quotes(bytes, q_end));
            }
            let v_end = scan_unquoted_kv_end(bytes, after_eq);
            if v_end > after_eq {
                return Some(v_end);
            }
        }
    }
    None
}

pub(crate) fn scan_post_stars_delimited_quotes(bytes: &[u8], mut end: usize) -> usize {
    loop {
        let ws = skip_json_hws_forward(bytes, end);
        if ws < bytes.len()
            && matches!(bytes[ws], b',' | b';')
            && !looks_like_next_http_header(bytes, ws + 1)
        {
            let delim = bytes[ws];
            let after_delim = skip_json_hws_forward(bytes, ws + 1);
            if is_opening_auth_quote(bytes, after_delim)
                && let Some(scan) = scan_quoted_auth_credential_detail(bytes, after_delim)
                && !is_comma_json_key_entry(bytes, delim, &scan)
            {
                end = scan.end;
                continue;
            }
            if bytes[after_delim..].starts_with(REDACTED_TOKEN.as_bytes())
                && let Some(next_end) =
                    scan_after_redacted_token(bytes, after_delim + REDACTED_TOKEN.len())
            {
                end = next_end;
                continue;
            }
        }
        if let Some(next_end) = scan_eq_assign_after_stars(bytes, ws)
            && next_end > end
        {
            end = next_end;
            continue;
        }
        if ws > end && ws < bytes.len() {
            if is_opening_auth_quote(bytes, ws)
                && let Some(q_end) = scan_quoted_auth_credential(bytes, ws)
            {
                end = q_end;
                continue;
            }
            if bytes[ws..].starts_with(REDACTED_TOKEN.as_bytes())
                && let Some(next_end) = scan_after_redacted_token(bytes, ws + REDACTED_TOKEN.len())
            {
                end = next_end;
                continue;
            }
        }
        break;
    }
    end
}

pub(crate) fn scan_after_redacted_token(bytes: &[u8], after_redacted: usize) -> Option<usize> {
    if after_redacted >= bytes.len() {
        return None;
    }
    if matches!(bytes[after_redacted], b'"' | b'\'') {
        if looks_like_json_string_close(bytes, after_redacted) {
            return None;
        }
        return scan_quoted_auth_credential(bytes, after_redacted)
            .map(|end| scan_post_stars_delimited_quotes(bytes, end));
    }
    if bytes[after_redacted] == b'\\' {
        let bs = count_backslashes(bytes, after_redacted);
        if bs % 2 == 1 && matches!(bytes.get(after_redacted + bs), Some(b'"' | b'\'')) {
            if bytes.get(after_redacted + bs) == Some(&b'"')
                && looks_like_json_string_close(bytes, after_redacted + bs)
            {
                return None;
            }
            return scan_quoted_auth_credential(bytes, after_redacted)
                .map(|end| scan_post_stars_delimited_quotes(bytes, end));
        }
    }
    let eq_pos = skip_json_hws_forward(bytes, after_redacted);
    if eq_pos > after_redacted && is_opening_auth_quote(bytes, eq_pos) {
        return scan_quoted_auth_credential(bytes, eq_pos)
            .map(|end| scan_post_stars_delimited_quotes(bytes, end));
    }
    if eq_pos < bytes.len()
        && matches!(bytes[eq_pos], b',' | b';')
        && !looks_like_next_http_header(bytes, eq_pos + 1)
    {
        let delim = bytes[eq_pos];
        let after_delim = skip_json_hws_forward(bytes, eq_pos + 1);
        if is_opening_auth_quote(bytes, after_delim)
            && let Some(scan) = scan_quoted_auth_credential_detail(bytes, after_delim)
            && !is_comma_json_key_entry(bytes, delim, &scan)
        {
            return Some(scan_post_stars_delimited_quotes(bytes, scan.end));
        }
        if bytes[after_delim..].starts_with(REDACTED_TOKEN.as_bytes())
            && let Some(next_end) =
                scan_after_redacted_token(bytes, after_delim + REDACTED_TOKEN.len())
        {
            return Some(next_end);
        }
    }
    if let Some(eq_end) = scan_eq_assign_after_stars(bytes, eq_pos) {
        return Some(eq_end);
    }
    None
}

pub(crate) fn is_auth_param_kv_token(
    bytes: &[u8],
    tok_start: usize,
    tok_end: usize,
    first_tok_lower: &str,
) -> bool {
    let tok = &bytes[tok_start..tok_end];
    let is_single_token_only_scheme = matches!(
        first_tok_lower,
        "basic"
            | "bearer"
            | "negotiate"
            | "ntlm"
            | "dpop"
            | "apikey"
            | "api-key"
            | "api_key"
            | "private-token"
            | "pat"
            | "bot"
    );
    if let Some(eq_rel) = tok.iter().position(|&b| b == b'=') {
        let param_name = &tok[..eq_rel];
        if !is_valid_auth_param_name(param_name) {
            return false;
        }
        let after_eq = &tok[eq_rel + 1..];
        if after_eq.is_empty() {
            if is_opening_auth_quote(bytes, tok_end) {
                return true;
            }
            if matches!(bytes.get(tok_end), Some(b'"' | b'\'')) {
                return false;
            }
            let after_ws = skip_json_hws_forward(bytes, tok_end);
            if after_ws > tok_end
                && after_ws < bytes.len()
                && !matches!(
                    bytes[after_ws],
                    b'\r' | b'\n' | b'\0' | b',' | b';' | b'&' | b')' | b']' | b'}'
                )
                && !looks_like_next_http_header(bytes, after_ws)
            {
                if is_single_token_only_scheme {
                    return is_opening_auth_quote(bytes, after_ws);
                }
                return !(matches!(bytes[after_ws], b'"' | b'\'')
                    && looks_like_json_string_close(bytes, after_ws))
                    && !is_json_escaped_string_close(bytes, after_ws);
            }
            return false;
        }
        if after_eq == b"=" {
            if is_opening_auth_quote(bytes, tok_end) {
                return true;
            }
            if matches!(bytes.get(tok_end), Some(b'"' | b'\'')) {
                return false;
            }
            let after_ws = skip_json_hws_forward(bytes, tok_end);
            return after_ws > tok_end
                && (is_opening_auth_quote(bytes, after_ws)
                    || bytes[after_ws..].starts_with(REDACTED_TOKEN.as_bytes()));
        }
        if after_eq.starts_with(b"=") {
            return after_eq.len() > 1 && after_eq[1] != b'=';
        }
        if after_eq.iter().all(|&b| b == b'\\')
            && after_eq.len().is_multiple_of(2)
            && ((matches!(bytes.get(tok_end), Some(b'"' | b'\''))
                && looks_like_json_string_close(bytes, tok_end))
                || is_json_escaped_string_close(bytes, tok_end))
        {
            return false;
        }
        return true;
    }

    if !is_valid_auth_param_name(tok) {
        return false;
    }
    let ws_after_name = skip_json_hws_forward(bytes, tok_end);
    if ws_after_name >= bytes.len() || bytes[ws_after_name] != b'=' {
        return false;
    }
    let eq_end = if bytes.get(ws_after_name + 1) == Some(&b'=') {
        ws_after_name + 2
    } else {
        ws_after_name + 1
    };
    if bytes.get(eq_end) == Some(&b'=') {
        return false;
    }
    if eq_end == ws_after_name + 2 {
        let after_eq_ws = skip_json_hws_forward(bytes, eq_end);
        if after_eq_ws >= bytes.len() {
            return false;
        }
        if is_opening_auth_quote(bytes, after_eq_ws) {
            return true;
        }
        return !is_kv_stop_byte(bytes[after_eq_ws])
            && !looks_like_next_http_header(bytes, after_eq_ws);
    }
    true
}

fn is_auth_eq3_payload_start(bytes: &[u8], eq_val: usize) -> bool {
    eq_val < bytes.len()
        && !matches!(
            bytes[eq_val],
            b',' | b';' | b'&' | b'\r' | b'\n' | b'\0' | b']' | b'}' | b')'
        )
        && !(matches!(bytes[eq_val], b'"' | b'\'') && looks_like_json_string_close(bytes, eq_val))
        && !is_json_escaped_string_close(bytes, eq_val)
        && skip_json_ws_and_escaped_newlines(bytes, eq_val) == eq_val
        && !looks_like_next_http_header(bytes, eq_val)
}

fn is_auth_prose_word(word_lower: &[u8]) -> bool {
    AUTH_PROSE_STATUS_WORDS
        .iter()
        .any(|w| w.as_bytes() == word_lower)
        || AUTH_PROSE_CONNECTOR_WORDS
            .iter()
            .any(|w| w.as_bytes() == word_lower)
}

pub(crate) fn is_base64_padded_token(bytes: &[u8], tok_start: usize, tok_end: usize) -> bool {
    if tok_end <= tok_start + 2 {
        return false;
    }
    let tok = &bytes[tok_start..tok_end];
    let Some(eq_rel) = tok.iter().position(|&b| b == b'=') else {
        return false;
    };
    if eq_rel < 2 {
        return false;
    }
    let prefix = &tok[..eq_rel];
    let suffix = &tok[eq_rel..];
    if suffix != b"=" && suffix != b"==" {
        return false;
    }
    if !prefix
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'-' | b'_'))
    {
        return false;
    }
    if is_opening_auth_quote(bytes, tok_end) {
        return false;
    }
    if is_valid_auth_param_name(prefix)
        && is_opening_auth_quote(bytes, skip_json_hws_forward(bytes, tok_end))
    {
        return false;
    }
    true
}

pub(crate) fn is_user_pass_credential_token(
    bytes: &[u8],
    tok_start: usize,
    tok_end: usize,
) -> bool {
    if tok_end <= tok_start + 2 {
        return false;
    }
    let tok = &bytes[tok_start..tok_end];
    let Some(colon_rel) = tok.iter().position(|&b| b == b':') else {
        return false;
    };
    if colon_rel == 0 || colon_rel + 1 >= tok.len() {
        return false;
    }
    let left = &tok[..colon_rel];
    let right = &tok[colon_rel + 1..];
    if right.starts_with(b"//") {
        return false;
    }
    !(left == REDACTED_TOKEN.as_bytes() && right == REDACTED_TOKEN.as_bytes())
}

fn is_auth_param_kv_follow_on_token(bytes: &[u8], lower_bytes: &[u8], pos: usize) -> bool {
    if pos >= bytes.len()
        || matches!(
            bytes[pos],
            b'\r' | b'\n' | b'\0' | b',' | b';' | b'&' | b')' | b']' | b'}' | b'='
        )
        || (matches!(bytes[pos], b'"' | b'\'') && looks_like_json_string_close(bytes, pos))
        || is_json_escaped_string_close(bytes, pos)
        || looks_like_next_http_header(bytes, pos)
    {
        return false;
    }
    if is_opening_auth_quote(bytes, pos) || bytes[pos..].starts_with(REDACTED_TOKEN.as_bytes()) {
        return true;
    }
    let tok_end = scan_unquoted_auth_first_token_end(bytes, pos);
    if tok_end <= pos {
        return false;
    }
    if is_auth_param_kv_token(bytes, pos, tok_end, "") {
        return true;
    }
    let tok_lower = &lower_bytes[pos..tok_end];
    if HTTP_AUTH_SCHEMES.iter().any(|s| s.as_bytes() == tok_lower) {
        let after_ws = skip_json_hws_forward(bytes, tok_end);
        if after_ws > tok_end
            && after_ws < bytes.len()
            && !matches!(
                bytes[after_ws],
                b'\r' | b'\n' | b'\0' | b',' | b';' | b'&' | b')' | b']' | b'}'
            )
            && !looks_like_next_http_header(bytes, after_ws)
        {
            if is_opening_auth_quote(bytes, after_ws)
                || bytes[after_ws..].starts_with(REDACTED_TOKEN.as_bytes())
            {
                return true;
            }
            let arg_end = scan_unquoted_auth_first_token_end(bytes, after_ws);
            return arg_end > after_ws && !is_auth_prose_word(&lower_bytes[after_ws..arg_end]);
        }
    }
    false
}

fn is_auth_param_kv_chain_start(bytes: &[u8], lower_bytes: &[u8], ws: usize) -> bool {
    if ws >= bytes.len()
        || matches!(
            bytes[ws],
            b'\r' | b'\n' | b'\0' | b',' | b';' | b'&' | b')' | b']' | b'}' | b'='
        )
        || (matches!(bytes[ws], b'"' | b'\'') && looks_like_json_string_close(bytes, ws))
        || is_json_escaped_string_close(bytes, ws)
        || looks_like_next_http_header(bytes, ws)
    {
        return false;
    }
    let tok_end = scan_unquoted_auth_first_token_end(bytes, ws);
    if tok_end <= ws {
        return false;
    }
    if is_user_pass_credential_token(bytes, ws, tok_end) {
        return false;
    }
    if !is_auth_param_kv_token(bytes, ws, tok_end, "") {
        return false;
    }
    let tok = &bytes[ws..tok_end];
    let lower_tok = &lower_bytes[ws..tok_end];
    let Some(eq_rel) = tok.iter().position(|&b| b == b'=') else {
        return true;
    };
    let param_name_lower = &lower_tok[..eq_rel];
    let after_eq = &tok[eq_rel + 1..];
    if after_eq.is_empty() {
        if is_opening_auth_quote(bytes, tok_end) {
            return true;
        }
        let after_ws = skip_json_hws_forward(bytes, tok_end);
        if after_ws > tok_end {
            if is_opening_auth_quote(bytes, after_ws) {
                return true;
            }
            if is_base64_padded_token(bytes, ws, tok_end) {
                let val_end = scan_unquoted_auth_first_token_end(bytes, after_ws);
                if val_end > after_ws {
                    let after_val_ws = skip_json_hws_forward(bytes, val_end);
                    if after_val_ws < bytes.len()
                        && bytes[after_val_ws] == b','
                        && !looks_like_next_http_header(bytes, after_val_ws + 1)
                    {
                        let after_comma = skip_json_hws_forward(bytes, after_val_ws + 1);
                        return is_auth_param_kv_follow_on_token(bytes, lower_bytes, after_comma);
                    }
                    if after_val_ws > val_end {
                        return is_auth_param_kv_follow_on_token(bytes, lower_bytes, after_val_ws);
                    }
                }
                return false;
            }
            return true;
        }
        return false;
    }
    if after_eq.starts_with(b"=") {
        return true;
    }
    if SENSITIVE_KEY_NAMES
        .iter()
        .any(|s| s.as_bytes() == param_name_lower)
    {
        return true;
    }
    let after_tok_ws = skip_json_hws_forward(bytes, tok_end);
    if after_tok_ws < bytes.len()
        && bytes[after_tok_ws] == b','
        && !looks_like_next_http_header(bytes, after_tok_ws + 1)
    {
        let after_comma = skip_json_hws_forward(bytes, after_tok_ws + 1);
        return is_auth_param_kv_follow_on_token(bytes, lower_bytes, after_comma);
    }
    if after_tok_ws > tok_end {
        return is_auth_param_kv_follow_on_token(bytes, lower_bytes, after_tok_ws);
    }
    false
}

pub(crate) fn scan_space_separated_auth_param_kv_end(
    bytes: &[u8],
    lower_bytes: &[u8],
    pos: usize,
    is_kv_eq: bool,
) -> Option<usize> {
    let ws = skip_json_hws_forward(bytes, pos);
    if ws < bytes.len() && is_auth_param_kv_chain_start(bytes, lower_bytes, ws) {
        let end = scan_auth_param_payload_ex(bytes, ws, is_kv_eq);
        if end > ws {
            return Some(end);
        }
    }
    None
}

pub(crate) fn consume_trailing_special_cred_and_param_tokens(
    bytes: &[u8],
    lower_bytes: &[u8],
    mut pos: usize,
    is_kv_eq: bool,
) -> usize {
    loop {
        let next_special = consume_trailing_special_cred_tokens(bytes, pos);
        if next_special > pos {
            pos = next_special;
            continue;
        }
        if let Some(next_kv) =
            scan_space_separated_auth_param_kv_end(bytes, lower_bytes, pos, is_kv_eq)
            && next_kv > pos
        {
            pos = next_kv;
            continue;
        }
        break;
    }
    pos
}

pub(crate) fn consume_trailing_special_cred_tokens(bytes: &[u8], mut pos: usize) -> usize {
    loop {
        let ws = skip_json_hws_forward(bytes, pos);
        if ws <= pos || ws >= bytes.len() {
            break;
        }
        if matches!(
            bytes[ws],
            b'\r' | b'\n' | b'\0' | b',' | b';' | b'&' | b')' | b']' | b'}' | b'='
        ) || (matches!(bytes[ws], b'"' | b'\'') && looks_like_json_string_close(bytes, ws))
            || is_json_escaped_string_close(bytes, ws)
            || looks_like_next_http_header(bytes, ws)
        {
            break;
        }
        let tok_end = scan_unquoted_auth_first_token_end(bytes, ws);
        if tok_end > ws
            && (is_base64_padded_token(bytes, ws, tok_end)
                || is_user_pass_credential_token(bytes, ws, tok_end))
        {
            pos = tok_end;
            continue;
        }
        break;
    }
    pos
}

pub(crate) fn consume_bare_stars_credential_tokens(
    bytes: &[u8],
    lower_bytes: &[u8],
    mut pos: usize,
    sep_byte: u8,
) -> usize {
    loop {
        let chained = continue_auth_header_chain_for_sep(bytes, lower_bytes, pos, sep_byte);
        if chained > pos {
            pos = chained;
            continue;
        }
        let ws = skip_json_hws_forward(bytes, pos);
        if ws <= pos || ws >= bytes.len() {
            break;
        }
        if (sep_byte == b'=' && bytes[ws] == b'&')
            || matches!(
                bytes[ws],
                b'\r' | b'\n' | b'\0' | b',' | b';' | b'&' | b')' | b']' | b'}' | b'='
            )
            || (matches!(bytes[ws], b'"' | b'\'') && looks_like_json_string_close(bytes, ws))
            || is_json_escaped_string_close(bytes, ws)
            || looks_like_next_http_header(bytes, ws)
        {
            break;
        }
        let tok_end = scan_unquoted_auth_first_token_end(bytes, ws);
        if tok_end > ws
            && (is_base64_padded_token(bytes, ws, tok_end)
                || is_user_pass_credential_token(bytes, ws, tok_end))
        {
            pos = tok_end;
            continue;
        }
        break;
    }
    pos
}

pub(crate) fn consume_scheme_trailing_tokens(
    bytes: &[u8],
    lower_bytes: &[u8],
    mut pos: usize,
    is_kv_eq: bool,
) -> usize {
    loop {
        pos = scan_post_stars_delimited_quotes(bytes, pos);
        let ws = skip_json_hws_forward(bytes, pos);
        if ws <= pos || ws >= bytes.len() {
            break;
        }
        if is_kv_eq && bytes[ws] == b'&' {
            break;
        }
        if matches!(
            classify_bearer_eq_sep(bytes, ws),
            BearerEqSep::TripleEqEnd(_)
        ) {
            break;
        }
        if let Some(next_end) = scan_eq_assign_after_stars(bytes, ws)
            && next_end > pos
        {
            pos = next_end;
            continue;
        }
        if matches!(
            bytes[ws],
            b'\r' | b'\n' | b'\0' | b',' | b';' | b'&' | b')' | b']' | b'}' | b'='
        ) {
            break;
        }
        if (matches!(bytes[ws], b'"' | b'\'') && looks_like_json_string_close(bytes, ws))
            || is_json_escaped_string_close(bytes, ws)
            || looks_like_next_http_header(bytes, ws)
        {
            break;
        }
        if let Some(q_end) = scan_quoted_auth_credential(bytes, ws) {
            pos = q_end;
            continue;
        }
        if bytes[ws..].starts_with(REDACTED_TOKEN.as_bytes()) {
            let after_stars = ws + REDACTED_TOKEN.len();
            pos = scan_after_redacted_token(bytes, after_stars)
                .unwrap_or_else(|| scan_unquoted_auth_first_token_end(bytes, ws));
            continue;
        }
        let tok_end = scan_unquoted_auth_first_token_end(bytes, ws);
        if tok_end <= ws {
            break;
        }
        let has_eq = bytes[ws..tok_end].contains(&b'=');
        let has_colon = bytes[ws..tok_end].contains(&b':');
        if has_colon && !is_user_pass_credential_token(bytes, ws, tok_end) {
            break;
        }
        if !is_base64_padded_token(bytes, ws, tok_end)
            && let Some(kv_end) =
                scan_space_separated_auth_param_kv_end(bytes, lower_bytes, pos, is_kv_eq)
            && kv_end > pos
        {
            pos = kv_end;
            continue;
        }
        if has_eq && !is_base64_padded_token(bytes, ws, tok_end) {
            break;
        }
        let tok_lower = &lower_bytes[ws..tok_end];
        if HTTP_AUTH_SCHEMES.iter().any(|s| s.as_bytes() == tok_lower)
            || SENSITIVE_KEY_NAMES
                .iter()
                .any(|s| s.as_bytes() == tok_lower)
                && matches!(
                    bytes.get(skip_json_hws_forward(
                        bytes,
                        kv_key_end_after_optional_quote(bytes, tok_end)
                    )),
                    Some(b':' | b'=')
                )
            || is_auth_prose_word(tok_lower)
        {
            break;
        }
        pos = tok_end;
    }
    pos
}

fn scan_eq_header_triple_eq_payload(bytes: &[u8], lower_bytes: &[u8], start: usize) -> usize {
    let mut end = match classify_bearer_eq_sep(bytes, start) {
        BearerEqSep::TripleEqEnd(eq_end) => eq_end,
        _ => return start,
    };
    let eq_val = skip_json_hws_forward(bytes, end);
    if !is_auth_eq3_payload_start(bytes, eq_val) {
        return end;
    }
    loop {
        let tok_start = skip_json_hws_forward(bytes, end);
        if !is_auth_eq3_payload_start(bytes, tok_start) {
            break;
        }
        if let Some(q_end) = scan_quoted_auth_credential(bytes, tok_start) {
            end = consume_scheme_trailing_tokens(bytes, lower_bytes, q_end, true);
            break;
        }
        if bytes[tok_start..].starts_with(REDACTED_TOKEN.as_bytes()) {
            let after_stars = tok_start + REDACTED_TOKEN.len();
            let after_tok = scan_after_redacted_token(bytes, after_stars)
                .unwrap_or_else(|| scan_unquoted_auth_first_token_end(bytes, tok_start));
            end = consume_scheme_trailing_tokens(bytes, lower_bytes, after_tok, true);
            continue;
        }
        let k = scan_unquoted_auth_first_token_end(bytes, tok_start);
        if k <= tok_start {
            break;
        }
        if is_auth_param_kv_token(bytes, tok_start, k, "") {
            end = scan_auth_param_payload_ex(bytes, tok_start, true).max(k);
            break;
        }
        end = k;
        let tok_lower = &lower_bytes[tok_start..k];
        if matches!(
            classify_bearer_eq_sep(bytes, tok_start),
            BearerEqSep::TripleEqEnd(_)
        ) || HTTP_AUTH_SCHEMES.iter().any(|s| s.as_bytes() == tok_lower)
            || bytes[tok_start..k].windows(3).any(|w| w == b"===")
        {
            continue;
        }
        let next_ws = skip_json_hws_forward(bytes, end);
        if next_ws > end
            && matches!(
                classify_bearer_eq_sep(bytes, next_ws),
                BearerEqSep::TripleEqEnd(_)
            )
        {
            continue;
        }
        end = consume_scheme_trailing_tokens(bytes, lower_bytes, end, true);
        break;
    }
    end
}

fn scan_auth_scheme_step_for_eq(
    bytes: &[u8],
    lower_bytes: &[u8],
    scheme_start: usize,
    scheme_end: usize,
) -> usize {
    let scheme_lower = &lower_bytes[scheme_start..scheme_end];
    let after_ws = skip_json_hws_forward(bytes, scheme_end);
    if after_ws <= scheme_end || after_ws >= bytes.len() {
        return scheme_end;
    }
    if MULTI_PARAM_AUTH_SCHEMES
        .iter()
        .any(|s| s.as_bytes() == scheme_lower)
    {
        return scan_auth_param_payload_ex(bytes, after_ws, true).max(scheme_end);
    }
    if let Some(q_end) = scan_quoted_auth_credential(bytes, after_ws) {
        let end = scan_post_stars_delimited_quotes(bytes, q_end);
        return consume_scheme_trailing_tokens(bytes, lower_bytes, end, true);
    }
    if bytes[after_ws..].starts_with(REDACTED_TOKEN.as_bytes()) {
        let after_stars = after_ws + REDACTED_TOKEN.len();
        let end = scan_after_redacted_token(bytes, after_stars)
            .unwrap_or_else(|| scan_unquoted_auth_first_token_end(bytes, after_ws));
        return consume_scheme_trailing_tokens(bytes, lower_bytes, end, true);
    }
    if matches!(
        classify_bearer_eq_sep(bytes, after_ws),
        BearerEqSep::TripleEqEnd(_)
    ) {
        return scan_eq_header_triple_eq_payload(bytes, lower_bytes, after_ws);
    }
    let k = scan_unquoted_auth_first_token_end(bytes, after_ws);
    if k > after_ws {
        let scheme_str = std::str::from_utf8(scheme_lower).unwrap_or("");
        if is_auth_param_kv_token(bytes, after_ws, k, scheme_str) {
            return scan_auth_param_payload_ex(bytes, after_ws, true);
        }
        return consume_scheme_trailing_tokens(bytes, lower_bytes, k, true);
    }
    scheme_end
}

fn starts_with_auth_scheme(
    bytes: &[u8],
    lower_bytes: &[u8],
    pos: usize,
) -> Option<(&'static str, usize)> {
    let matched_scheme = HTTP_AUTH_SCHEMES
        .iter()
        .copied()
        .filter(|scheme| lower_bytes[pos..].starts_with(scheme.as_bytes()))
        .max_by_key(|scheme| scheme.len())?;
    let after_scheme = pos + matched_scheme.len();
    let has_valid_boundary = skip_json_hws_forward(bytes, after_scheme) > after_scheme
        || matches!(bytes.get(after_scheme), Some(b'=' | b':'));
    if !has_valid_boundary {
        return None;
    }
    Some((matched_scheme, after_scheme))
}

fn starts_with_non_kv_auth_scheme_colon(bytes: &[u8], lower_bytes: &[u8], pos: usize) -> bool {
    let k = skip_json_hws_forward(bytes, pos);
    if let Some((scheme, after_scheme)) = starts_with_auth_scheme(bytes, lower_bytes, k) {
        return bytes.get(after_scheme) == Some(&b':') && !SENSITIVE_KEY_NAMES.contains(&scheme);
    }
    false
}

fn scan_scheme_arg_after_sep(
    bytes: &[u8],
    lower_bytes: &[u8],
    matched_scheme: &str,
    b_arg: usize,
    is_kv_eq: bool,
    allow_prose_first_unquoted: bool,
) -> Option<usize> {
    if b_arg >= bytes.len() || looks_like_next_http_header(bytes, b_arg) {
        return None;
    }
    if MULTI_PARAM_AUTH_SCHEMES.contains(&matched_scheme) {
        let end = scan_auth_param_payload_ex(bytes, b_arg, is_kv_eq);
        if end > b_arg {
            return Some(end);
        }
    }
    if is_opening_auth_quote(bytes, b_arg)
        && let Some(scan) = scan_quoted_auth_credential_detail(bytes, b_arg)
    {
        let end = scan_post_stars_delimited_quotes(bytes, scan.end);
        return Some(consume_scheme_trailing_tokens(
            bytes,
            lower_bytes,
            end,
            is_kv_eq,
        ));
    }
    if bytes[b_arg..].starts_with(REDACTED_TOKEN.as_bytes()) {
        let after_stars = b_arg + REDACTED_TOKEN.len();
        let end = scan_after_redacted_token(bytes, after_stars)
            .unwrap_or_else(|| scan_unquoted_auth_first_token_end(bytes, b_arg));
        return Some(consume_scheme_trailing_tokens(
            bytes,
            lower_bytes,
            end,
            is_kv_eq,
        ));
    }
    let kv_k = scan_unquoted_kv_end(bytes, b_arg);
    if kv_k > b_arg && is_auth_param_kv_token(bytes, b_arg, kv_k, matched_scheme) {
        let end = scan_auth_param_payload_ex(bytes, b_arg, is_kv_eq);
        if end > b_arg {
            return Some(end);
        }
    }
    if let Ok(input) = std::str::from_utf8(bytes) {
        let b_end = scan_unquoted_bearer_token_end(input, bytes, b_arg);
        if b_end > b_arg {
            if !allow_prose_first_unquoted && is_auth_prose_word(&lower_bytes[b_arg..b_end]) {
                return None;
            }
            return Some(consume_scheme_trailing_tokens(
                bytes,
                lower_bytes,
                b_end,
                is_kv_eq,
            ));
        }
    }
    None
}

fn match_chained_scheme_sep_step(
    bytes: &[u8],
    lower_bytes: &[u8],
    cand: usize,
    is_kv_eq: bool,
) -> Option<usize> {
    let (matched_scheme, after_scheme) = starts_with_auth_scheme(bytes, lower_bytes, cand)?;
    let sep_pos = skip_json_hws_forward(bytes, after_scheme);
    let mut b_arg = if bytes.get(sep_pos) == Some(&b':') {
        skip_json_hws_forward(bytes, sep_pos + 1)
    } else {
        match classify_bearer_eq_sep(bytes, sep_pos) {
            BearerEqSep::NotEq => {
                if sep_pos == after_scheme {
                    return None;
                }
                sep_pos
            }
            BearerEqSep::TripleEqEnd(eq_end) => {
                let end = if MULTI_PARAM_AUTH_SCHEMES.contains(&matched_scheme) {
                    let eq_val = skip_json_hws_forward(bytes, eq_end);
                    if is_auth_eq3_payload_start(bytes, eq_val) {
                        scan_auth_param_payload_ex(bytes, eq_val, is_kv_eq).max(eq_end)
                    } else {
                        eq_end
                    }
                } else {
                    scan_eq_header_triple_eq_payload(bytes, lower_bytes, sep_pos)
                };
                return (end > cand).then_some(end.max(eq_end));
            }
            BearerEqSep::AssignValStart(v) => v,
        }
    };
    if b_arg >= bytes.len()
        || matches!(
            bytes[b_arg],
            b'\r' | b'\n' | b'\0' | b',' | b';' | b'&' | b')' | b']' | b'}'
        )
        || (matches!(bytes[b_arg], b'"' | b'\'') && looks_like_json_string_close(bytes, b_arg))
        || is_json_escaped_string_close(bytes, b_arg)
    {
        return None;
    }
    b_arg = skip_json_hws_forward(bytes, b_arg);
    if !is_kv_eq {
        if !is_opening_auth_quote(bytes, b_arg)
            && !bytes[b_arg..].starts_with(REDACTED_TOKEN.as_bytes())
        {
            let arg_end = scan_unquoted_auth_first_token_end(bytes, b_arg);
            if arg_end > b_arg && is_auth_prose_word(&lower_bytes[b_arg..arg_end]) {
                return None;
            }
        }
        let end = scan_auth_param_payload(bytes, b_arg);
        return (end > b_arg).then_some(end);
    }
    scan_scheme_arg_after_sep(bytes, lower_bytes, matched_scheme, b_arg, true, false)
        .filter(|&end| end > b_arg)
}

pub(crate) fn continue_auth_header_chain_for_sep(
    bytes: &[u8],
    lower_bytes: &[u8],
    mut pos: usize,
    sep_byte: u8,
) -> usize {
    let is_kv_eq = sep_byte == b'=';
    let is_triple_eq_with_payload = |cand_start: usize| -> bool {
        matches!(
            classify_bearer_eq_sep(bytes, cand_start),
            BearerEqSep::TripleEqEnd(eq_end)
                if is_auth_eq3_payload_start(bytes, skip_json_hws_forward(bytes, eq_end))
        )
    };
    let is_scheme_with_arg_at = |cand_start: usize, tok_end: usize| -> bool {
        let tok = &lower_bytes[cand_start..tok_end];
        if !HTTP_AUTH_SCHEMES.iter().any(|s| s.as_bytes() == tok) {
            return false;
        }
        let after_scheme_ws = skip_json_hws_forward(bytes, tok_end);
        if after_scheme_ws <= tok_end
            || after_scheme_ws >= bytes.len()
            || matches!(
                bytes[after_scheme_ws],
                b'\r' | b'\n' | b'\0' | b',' | b';' | b'&' | b')' | b']' | b'}'
            )
            || looks_like_next_http_header(bytes, after_scheme_ws)
            || (matches!(bytes[after_scheme_ws], b'"' | b'\'')
                && looks_like_json_string_close(bytes, after_scheme_ws))
            || is_json_escaped_string_close(bytes, after_scheme_ws)
        {
            return false;
        }
        if !is_opening_auth_quote(bytes, after_scheme_ws)
            && !bytes[after_scheme_ws..].starts_with(REDACTED_TOKEN.as_bytes())
        {
            let arg_end = scan_unquoted_auth_first_token_end(bytes, after_scheme_ws);
            if arg_end > after_scheme_ws {
                let arg_lower = &lower_bytes[after_scheme_ws..arg_end];
                if is_auth_prose_word(arg_lower) {
                    return false;
                }
            }
        }
        true
    };

    loop {
        pos = scan_post_stars_delimited_quotes(bytes, pos);
        let ws = skip_json_hws_forward(bytes, pos);
        if is_kv_eq && ws < bytes.len() && bytes[ws] == b'&' {
            break;
        }
        if ws < bytes.len()
            && matches!(bytes[ws], b',' | b';')
            && (!looks_like_next_http_header(bytes, ws + 1)
                || starts_with_non_kv_auth_scheme_colon(bytes, lower_bytes, ws + 1))
        {
            let after_delim = skip_json_hws_forward(bytes, ws + 1);
            if is_triple_eq_with_payload(after_delim) {
                let next_pos = if is_kv_eq {
                    scan_eq_header_triple_eq_payload(bytes, lower_bytes, after_delim)
                } else {
                    scan_auth_param_payload(bytes, after_delim)
                };
                if next_pos > after_delim {
                    pos = next_pos;
                    continue;
                }
            }
            let tok_end = scan_unquoted_auth_first_token_end(bytes, after_delim);
            if tok_end > after_delim {
                let is_scheme_with_arg = is_scheme_with_arg_at(after_delim, tok_end);
                let is_param = (bytes[ws] == b',' || !is_kv_eq)
                    && is_auth_param_kv_token(bytes, after_delim, tok_end, "");
                if is_scheme_with_arg || is_param {
                    let next_pos = if is_scheme_with_arg && is_kv_eq {
                        scan_auth_scheme_step_for_eq(bytes, lower_bytes, after_delim, tok_end)
                    } else {
                        scan_auth_param_payload_ex(bytes, after_delim, is_kv_eq)
                    };
                    if next_pos > after_delim {
                        pos = next_pos;
                        continue;
                    }
                }
            }
            if let Some(next_pos) =
                match_chained_scheme_sep_step(bytes, lower_bytes, after_delim, is_kv_eq)
                && next_pos > after_delim
            {
                pos = next_pos;
                continue;
            }
        } else if ws < bytes.len()
            && !looks_like_next_http_header(bytes, ws)
            && is_triple_eq_with_payload(ws)
        {
            let next_pos = if is_kv_eq {
                scan_eq_header_triple_eq_payload(bytes, lower_bytes, ws)
            } else {
                scan_auth_param_payload(bytes, ws)
            };
            if next_pos > ws {
                pos = next_pos;
                continue;
            }
        } else if ws > pos && ws < bytes.len() {
            if !looks_like_next_http_header(bytes, ws) {
                let tok_end = scan_unquoted_auth_first_token_end(bytes, ws);
                if tok_end > ws && is_scheme_with_arg_at(ws, tok_end) {
                    let next_pos = if is_kv_eq {
                        scan_auth_scheme_step_for_eq(bytes, lower_bytes, ws, tok_end)
                    } else {
                        scan_auth_param_payload(bytes, ws)
                    };
                    if next_pos > ws {
                        pos = next_pos;
                        continue;
                    }
                }
            }
            if (!looks_like_next_http_header(bytes, ws)
                || starts_with_non_kv_auth_scheme_colon(bytes, lower_bytes, ws))
                && let Some(next_pos) =
                    match_chained_scheme_sep_step(bytes, lower_bytes, ws, is_kv_eq)
                && next_pos > ws
            {
                pos = next_pos;
                continue;
            }
            if let Some(next_pos) =
                scan_space_separated_auth_param_kv_end(bytes, lower_bytes, pos, is_kv_eq)
                && next_pos > pos
            {
                pos = next_pos;
                continue;
            }
        } else if ws == pos
            && ws < bytes.len()
            && let Some(next_pos) =
                scan_space_separated_auth_param_kv_end(bytes, lower_bytes, pos, is_kv_eq)
            && next_pos > pos
        {
            pos = next_pos;
            continue;
        }
        break;
    }
    pos
}

fn auth_scheme_sep_end(
    s: &str,
    bytes: &[u8],
    scheme_start: usize,
    after_scheme: usize,
) -> Option<usize> {
    let mut j = after_scheme;
    while let Some(ws) = s[j..].chars().next() {
        if is_bearer_sep_char(ws) {
            j += ws.len_utf8();
        } else {
            break;
        }
    }
    if j > after_scheme {
        let after_hws = skip_json_hws_forward(bytes, j);
        if after_hws > j {
            return Some(after_hws);
        }
        return Some(j);
    }
    let after_hws = skip_json_hws_forward(bytes, after_scheme);
    if after_hws > after_scheme {
        let preceded_by_bs = scheme_start >= 1 && bytes[scheme_start - 1] == b'\\';
        if !preceded_by_bs
            || bytes[after_hws..].starts_with(REDACTED_TOKEN.as_bytes())
            || is_opening_auth_quote(bytes, after_hws)
        {
            return Some(after_hws);
        }
    }
    None
}

fn scan_non_auth_scheme_kv_end(
    input: &str,
    bytes: &[u8],
    lower_bytes: &[u8],
    val_start: usize,
) -> Option<usize> {
    let matched_scheme = HTTP_AUTH_SCHEMES
        .iter()
        .copied()
        .filter(|scheme| lower_bytes[val_start..].starts_with(scheme.as_bytes()))
        .max_by_key(|scheme| scheme.len())?;
    let after_scheme = val_start + matched_scheme.len();
    let mut safe_fallback = after_scheme;
    let mut b_arg =
        if let Some(sep_end) = auth_scheme_sep_end(input, bytes, val_start, after_scheme) {
            sep_end
        } else if !matches!(
            classify_bearer_eq_sep(bytes, after_scheme),
            BearerEqSep::NotEq
        ) || bytes.get(after_scheme) == Some(&b':')
        {
            after_scheme
        } else {
            return None;
        };

    if bytes.get(b_arg) == Some(&b':') {
        safe_fallback = b_arg + 1;
        b_arg = skip_json_hws_forward(bytes, b_arg + 1);
    }
    match classify_bearer_eq_sep(bytes, b_arg) {
        BearerEqSep::NotEq => {}
        BearerEqSep::TripleEqEnd(eq_end) => {
            let end = if MULTI_PARAM_AUTH_SCHEMES.contains(&matched_scheme) {
                let eq_val = skip_json_hws_forward(bytes, eq_end);
                if is_auth_eq3_payload_start(bytes, eq_val) {
                    scan_auth_param_payload_ex(bytes, eq_val, true).max(eq_end)
                } else {
                    eq_end
                }
            } else {
                scan_eq_header_triple_eq_payload(bytes, lower_bytes, b_arg)
            };
            let end = continue_auth_header_chain_for_sep(bytes, lower_bytes, end.max(eq_end), b'=');
            return Some(end);
        }
        BearerEqSep::AssignValStart(v) => {
            let mut eq_end = b_arg + 1;
            if bytes.get(eq_end) == Some(&b'=') {
                eq_end += 1;
            }
            safe_fallback = eq_end;
            b_arg = v;
        }
    }

    if let Some(end) =
        scan_scheme_arg_after_sep(bytes, lower_bytes, matched_scheme, b_arg, true, true)
    {
        return Some(continue_auth_header_chain_for_sep(
            bytes,
            lower_bytes,
            end,
            b'=',
        ));
    }
    Some(safe_fallback)
}

fn scan_auth_header_scheme_arg_end(
    bytes: &[u8],
    lower: &str,
    arg_start: usize,
    scheme_key: &str,
    is_known_scheme: bool,
    is_multi_param_scheme: bool,
    sep_byte: u8,
) -> Option<usize> {
    let lower_bytes = lower.as_bytes();
    let is_kv_eq = sep_byte == b'=';

    if is_multi_param_scheme {
        let end = scan_auth_param_payload_ex(bytes, arg_start, is_kv_eq);
        if end > arg_start {
            return Some(end);
        }
    } else if let Some(q_end) = scan_quoted_auth_credential(bytes, arg_start) {
        let mut end = scan_post_stars_delimited_quotes(bytes, q_end);
        end = consume_scheme_trailing_tokens(bytes, lower_bytes, end, is_kv_eq);
        end = continue_auth_header_chain_for_sep(bytes, lower_bytes, end, sep_byte);
        return Some(end);
    } else if bytes[arg_start..].starts_with(REDACTED_TOKEN.as_bytes()) {
        let after_stars = arg_start + REDACTED_TOKEN.len();
        let mut end = scan_after_redacted_token(bytes, after_stars)
            .unwrap_or_else(|| scan_unquoted_auth_first_token_end(bytes, arg_start));
        end = consume_scheme_trailing_tokens(bytes, lower_bytes, end, is_kv_eq);
        end = continue_auth_header_chain_for_sep(bytes, lower_bytes, end, sep_byte);
        return Some(end);
    } else if let BearerEqSep::TripleEqEnd(eq_end) = classify_bearer_eq_sep(bytes, arg_start) {
        let mut end = if is_kv_eq {
            scan_eq_header_triple_eq_payload(bytes, lower_bytes, arg_start)
        } else {
            let eq_val = skip_json_hws_forward(bytes, eq_end);
            let mut p_end = eq_end;
            if is_auth_eq3_payload_start(bytes, eq_val) {
                let payload_end = scan_auth_param_payload(bytes, eq_val);
                if payload_end > eq_val {
                    p_end = payload_end;
                }
            }
            p_end
        };
        end = continue_auth_header_chain_for_sep(bytes, lower_bytes, end, sep_byte);
        return Some(end);
    } else if is_known_scheme
        && let BearerEqSep::AssignValStart(eq_val) = classify_bearer_eq_sep(bytes, arg_start)
        && eq_val < bytes.len()
    {
        if let Some(q_end) = scan_quoted_auth_credential(bytes, eq_val) {
            let mut end = scan_post_stars_delimited_quotes(bytes, q_end);
            end = consume_scheme_trailing_tokens(bytes, lower_bytes, end, is_kv_eq);
            end = continue_auth_header_chain_for_sep(bytes, lower_bytes, end, sep_byte);
            return Some(end);
        }
        if bytes[eq_val..].starts_with(REDACTED_TOKEN.as_bytes()) {
            let after_stars = eq_val + REDACTED_TOKEN.len();
            let mut end = scan_after_redacted_token(bytes, after_stars)
                .unwrap_or_else(|| scan_unquoted_auth_first_token_end(bytes, eq_val));
            end = consume_scheme_trailing_tokens(bytes, lower_bytes, end, is_kv_eq);
            end = continue_auth_header_chain_for_sep(bytes, lower_bytes, end, sep_byte);
            return Some(end);
        }
        let k = scan_unquoted_auth_first_token_end(bytes, eq_val);
        if k > eq_val {
            let end = if is_auth_param_kv_token(bytes, eq_val, k, scheme_key) {
                scan_auth_param_payload_ex(bytes, eq_val, is_kv_eq)
            } else if let Some(step_end) =
                match_chained_scheme_sep_step(bytes, lower_bytes, eq_val, is_kv_eq)
                && step_end > eq_val
            {
                continue_auth_header_chain_for_sep(bytes, lower_bytes, step_end, sep_byte).max(k)
            } else {
                let trail_end = consume_trailing_special_cred_tokens(bytes, k);
                continue_auth_header_chain_for_sep(bytes, lower_bytes, trail_end, sep_byte)
            };
            return Some(end);
        }
    } else {
        let k = scan_unquoted_auth_first_token_end(bytes, arg_start);
        if k > arg_start {
            let second_tok_lower = &lower[arg_start..k];
            let second_is_kv_pair = is_auth_param_kv_token(bytes, arg_start, k, scheme_key);
            if is_known_scheme
                || (!AUTH_PROSE_CONNECTOR_WORDS.contains(&second_tok_lower)
                    && !looks_like_next_http_header(bytes, arg_start))
            {
                let end = if second_is_kv_pair {
                    scan_auth_param_payload_ex(bytes, arg_start, is_kv_eq)
                } else if let Some(step_end) =
                    match_chained_scheme_sep_step(bytes, lower_bytes, arg_start, is_kv_eq)
                    && step_end > arg_start
                {
                    continue_auth_header_chain_for_sep(bytes, lower_bytes, step_end, sep_byte)
                        .max(k)
                } else {
                    let trail_end = consume_trailing_special_cred_tokens(bytes, k);
                    continue_auth_header_chain_for_sep(bytes, lower_bytes, trail_end, sep_byte)
                };
                return Some(end);
            }
        }
    }
    None
}

fn scrub_kv_assignments(input: &str) -> String {
    let lower = input.to_ascii_lowercase();
    let bytes = input.as_bytes();
    let lower_bytes = lower.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;

    while i < bytes.len() {
        let mut found_key: Option<(&str, usize)> = None;
        for &key in SENSITIVE_KEY_NAMES {
            let kb = key.as_bytes();
            if lower_bytes[i..].starts_with(kb)
                && (i == 0 || (!bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'_'))
            {
                let after = i + kb.len();
                let sep_start =
                    skip_json_hws_forward(bytes, kv_key_end_after_optional_quote(bytes, after));
                if bytes.get(sep_start) == Some(&b':') {
                    found_key = Some((key, sep_start));
                    break;
                }
                if bytes.get(sep_start) == Some(&b'=') {
                    let sep_idx = if bytes.get(sep_start + 1) == Some(&b'=') {
                        if bytes.get(sep_start + 2) == Some(&b'=') {
                            continue;
                        }
                        sep_start + 1
                    } else {
                        sep_start
                    };
                    found_key = Some((key, sep_idx));
                    break;
                }
            }
        }

        if let Some((matched_key, sep_idx)) = found_key {
            let sep_byte = bytes[sep_idx];
            let is_auth_header = matches!(matched_key, "authorization" | "proxy-authorization");
            out.push_str(&input[i..=sep_idx]);
            let mut j = skip_json_hws_forward(bytes, sep_idx + 1);
            out.push_str(&input[sep_idx + 1..j]);
            if j < bytes.len()
                && matches!(bytes[j], b'"' | b'\'')
                && !looks_like_json_string_close(bytes, j)
            {
                let quote = bytes[j];
                let q_val_start = j + 1;
                let mut q_pos = q_val_start;
                while q_pos < bytes.len()
                    && bytes[q_pos] != quote
                    && !matches!(bytes[q_pos], b'\r' | b'\n' | b'\0')
                {
                    if quote == b'\''
                        && bytes[q_pos] == b'"'
                        && looks_like_json_string_close(bytes, q_pos)
                    {
                        break;
                    }
                    if bytes[q_pos] == b'\\' {
                        match step_quoted_value_backslash(bytes, q_pos, quote) {
                            QuotedEscapeStep::Advance(next) => {
                                q_pos = next;
                            }
                            QuotedEscapeStep::Break(stop) => {
                                q_pos = stop;
                                break;
                            }
                        }
                    } else {
                        q_pos += 1;
                    }
                }
                if q_pos < bytes.len() && bytes[q_pos] == quote {
                    let mut after_chain = scan_post_stars_delimited_quotes(bytes, q_pos + 1);
                    if is_auth_header {
                        after_chain = consume_scheme_trailing_tokens(
                            bytes,
                            lower_bytes,
                            after_chain,
                            sep_byte == b'=',
                        );
                        after_chain = continue_auth_header_chain_for_sep(
                            bytes,
                            lower_bytes,
                            after_chain,
                            sep_byte,
                        );
                    } else {
                        after_chain = consume_bare_stars_credential_tokens(
                            bytes,
                            lower_bytes,
                            after_chain,
                            sep_byte,
                        );
                    }
                    if after_chain > q_pos + 1 {
                        out.push_str(REDACTED_TOKEN);
                        i = after_chain;
                        continue;
                    }
                    out.push(quote as char);
                    out.push_str(REDACTED_TOKEN);
                    out.push(quote as char);
                    i = q_pos + 1;
                    continue;
                }
                if q_pos > q_val_start {
                    out.push_str(REDACTED_TOKEN);
                    i = q_pos;
                    continue;
                }
                out.push(quote as char);
                i = q_pos;
                continue;
            }
            if j < bytes.len()
                && bytes[j] == b'\\'
                && let Some(scan) = scan_quoted_auth_credential_detail(bytes, j)
            {
                let inner = &bytes[scan.open_quote_end..scan.close_quote_start];
                if sep_byte == b':'
                    && scan.esc_depth.is_some()
                    && scan.closed_cleanly
                    && scan.quote == b'"'
                    && (inner == REDACTED_TOKEN.as_bytes() || inner.is_empty())
                    && is_nested_json_value_terminator(bytes, scan.end)
                {
                    out.push_str(&input[j..scan.open_quote_end]);
                    out.push_str(REDACTED_TOKEN);
                    out.push_str(&input[scan.close_quote_start..scan.end]);
                    i = scan.end;
                    continue;
                }
                let mut after_chain = scan_post_stars_delimited_quotes(bytes, scan.end);
                if is_auth_header {
                    after_chain = consume_scheme_trailing_tokens(
                        bytes,
                        lower_bytes,
                        after_chain,
                        sep_byte == b'=',
                    );
                    after_chain = continue_auth_header_chain_for_sep(
                        bytes,
                        lower_bytes,
                        after_chain,
                        sep_byte,
                    );
                } else {
                    after_chain = consume_bare_stars_credential_tokens(
                        bytes,
                        lower_bytes,
                        after_chain,
                        sep_byte,
                    );
                }
                out.push_str(REDACTED_TOKEN);
                i = after_chain;
                continue;
            }
            if bytes[j..].starts_with(REDACTED_TOKEN.as_bytes()) {
                let after_redacted = j + REDACTED_TOKEN.len();
                if let Some(mut end) = scan_after_redacted_token(bytes, after_redacted) {
                    end = consume_bare_stars_credential_tokens(bytes, lower_bytes, end, sep_byte);
                    out.push_str(REDACTED_TOKEN);
                    i = end;
                    continue;
                }
                let end = consume_bare_stars_credential_tokens(
                    bytes,
                    lower_bytes,
                    after_redacted,
                    sep_byte,
                );
                if end > after_redacted {
                    out.push_str(REDACTED_TOKEN);
                    i = end;
                    continue;
                }
                let k = if skip_json_ws_and_escaped_newlines(bytes, after_redacted) > after_redacted
                {
                    after_redacted
                } else {
                    scan_unquoted_kv_end(bytes, after_redacted)
                };
                if k > after_redacted {
                    out.push_str(REDACTED_TOKEN);
                    i = k;
                    continue;
                }
                out.push_str(REDACTED_TOKEN);
                i = after_redacted;
                continue;
            }
            let val_start = j;
            if !is_auth_header
                && let Some(scheme_end) =
                    scan_non_auth_scheme_kv_end(input, bytes, lower_bytes, val_start)
            {
                out.push_str(REDACTED_TOKEN);
                i = scheme_end;
                continue;
            }
            j = if is_auth_header {
                let raw_end = scan_unquoted_auth_first_token_end(bytes, val_start);
                if let Some((_, after_scheme)) =
                    starts_with_auth_scheme(bytes, lower_bytes, val_start)
                    && bytes.get(after_scheme) == Some(&b':')
                    && after_scheme < raw_end
                {
                    after_scheme + 1
                } else {
                    raw_end
                }
            } else {
                scan_unquoted_kv_end(bytes, val_start)
            };
            if j > val_start {
                let first_tok_lower = &lower[val_start..j];
                if is_auth_header
                    && sep_byte == b':'
                    && AUTH_PROSE_STATUS_WORDS.contains(&first_tok_lower)
                {
                    out.push_str(&input[val_start..j]);
                    i = j;
                    continue;
                }

                let is_already_redacted = &bytes[val_start..j] == REDACTED_TOKEN.as_bytes();
                if is_auth_header && !is_already_redacted {
                    if is_auth_param_kv_token(bytes, val_start, j, "") {
                        let end = scan_auth_param_payload_ex(bytes, val_start, sep_byte == b'=');
                        if end > val_start {
                            out.push_str(REDACTED_TOKEN);
                            i = end;
                            continue;
                        }
                    }
                    if let Some(eq3_rel) = bytes[val_start..j].windows(3).position(|w| w == b"===")
                    {
                        let mut eq_end = val_start + eq3_rel + 3;
                        while eq_end < j && bytes[eq_end] == b'=' {
                            eq_end += 1;
                        }
                        let mut end = if sep_byte == b':' {
                            let eq_val = skip_json_hws_forward(bytes, eq_end);
                            let mut p_end = eq_end;
                            if is_auth_eq3_payload_start(bytes, eq_val) {
                                let payload_end = scan_auth_param_payload(bytes, eq_val);
                                if payload_end > eq_val {
                                    p_end = payload_end;
                                }
                            }
                            p_end
                        } else {
                            scan_eq_header_triple_eq_payload(
                                bytes,
                                lower_bytes,
                                val_start + eq3_rel,
                            )
                        };
                        end = continue_auth_header_chain_for_sep(bytes, lower_bytes, end, sep_byte);
                        out.push_str(REDACTED_TOKEN);
                        i = end;
                        continue;
                    }
                    let after_ws = skip_json_hws_forward(bytes, j);
                    let scheme_key = first_tok_lower.strip_suffix(':').unwrap_or(first_tok_lower);
                    let is_known_scheme = HTTP_AUTH_SCHEMES.contains(&scheme_key);
                    let is_multi_param_scheme = MULTI_PARAM_AUTH_SCHEMES.contains(&scheme_key);

                    if after_ws > j && after_ws < bytes.len() {
                        if let Some(end) = scan_auth_header_scheme_arg_end(
                            bytes,
                            &lower,
                            after_ws,
                            scheme_key,
                            is_known_scheme,
                            is_multi_param_scheme,
                            sep_byte,
                        ) {
                            out.push_str(REDACTED_TOKEN);
                            i = end;
                            continue;
                        }
                    } else if after_ws == j
                        && is_known_scheme
                        && j > val_start
                        && bytes[j - 1] == b':'
                        && j < bytes.len()
                    {
                        if let Some(end) = scan_auth_header_scheme_arg_end(
                            bytes,
                            &lower,
                            j,
                            scheme_key,
                            is_known_scheme,
                            is_multi_param_scheme,
                            sep_byte,
                        ) {
                            out.push_str(REDACTED_TOKEN);
                            i = end;
                            continue;
                        }
                    } else if after_ws == j
                        && is_opening_auth_quote(bytes, j)
                        && let Some(q_end) = scan_quoted_auth_credential(bytes, j)
                    {
                        let mut end = scan_post_stars_delimited_quotes(bytes, q_end);
                        end = consume_scheme_trailing_tokens(
                            bytes,
                            lower_bytes,
                            end,
                            sep_byte == b'=',
                        );
                        end = continue_auth_header_chain_for_sep(bytes, lower_bytes, end, sep_byte);
                        out.push_str(REDACTED_TOKEN);
                        i = end;
                        continue;
                    }
                }

                let end = if is_auth_header && !is_already_redacted {
                    continue_auth_header_chain_for_sep(bytes, lower_bytes, j, sep_byte)
                } else if !is_auth_header
                    && !is_already_redacted
                    && let Some(kv_end) = scan_space_separated_auth_param_kv_end(
                        bytes,
                        lower_bytes,
                        j,
                        sep_byte == b'=',
                    )
                {
                    kv_end
                } else {
                    j
                };
                out.push_str(REDACTED_TOKEN);
                i = end;
                continue;
            }
            i = val_start;
            continue;
        }

        if let Some(ch) = input[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}
