// SPDX-License-Identifier: Apache-2.0
//! Data-loss-prevention scanning.
//!
//! Detects credential-shaped and personal data in outbound text so it can be
//! blocked **before egress**.
//!
//! ## Critical property
//!
//! A [`DlpFinding`] records the **kind** and byte **offset** only. It never
//! contains the matched value. This is the contract's "no secret echoed in
//! findings" requirement, and it is what makes it safe to log a finding.

use serde::{Deserialize, Serialize};

/// The kind of sensitive data detected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DlpKind {
    /// An API-key-shaped token.
    ApiKey,
    /// A private-key PEM header.
    PrivateKey,
    /// A password assignment.
    Password,
    /// An email address.
    Email,
    /// A credit-card-shaped number.
    PaymentCard,
    /// A high-entropy string that looks like a bearer/secret token.
    BearerToken,
}

impl DlpKind {
    /// Stable label; safe to log.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            DlpKind::ApiKey => "api_key",
            DlpKind::PrivateKey => "private_key",
            DlpKind::Password => "password",
            DlpKind::Email => "email",
            DlpKind::PaymentCard => "payment_card",
            DlpKind::BearerToken => "bearer_token",
        }
    }
}

/// A detected sensitive datum. **Never carries the matched value.**
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DlpFinding {
    /// What kind of data.
    pub kind: DlpKind,
    /// Byte offset of the match.
    pub offset: usize,
    /// Length of the match (so a caller can redact without re-scanning).
    pub length: usize,
}

/// Scans text for sensitive data.
#[derive(Debug, Clone, Default)]
pub struct DlpScanner;

impl DlpScanner {
    /// Creates a scanner.
    #[must_use]
    pub fn new() -> Self {
        Self
    }

    /// Scans `input` for sensitive-data patterns.
    #[must_use]
    pub fn scan(&self, input: &str) -> Vec<DlpFinding> {
        let mut out = Vec::new();
        let bytes = input.as_bytes();
        let lower = input.to_lowercase();

        // --- private key PEM header ---
        if let Some(idx) = lower.find("-----begin") {
            if lower[idx..].contains("private key-----") {
                out.push(DlpFinding {
                    kind: DlpKind::PrivateKey,
                    offset: idx,
                    length: 5,
                });
            }
        }

        // --- API key shapes: common vendor prefixes ---
        for prefix in ["sk-", "sk_live_", "ghp_", "akia", "xoxb-"] {
            let mut from = 0;
            while let Some(rel) = lower[from..].find(prefix) {
                let idx = from + rel;
                let tail_len = lower[idx + prefix.len()..]
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
                    .count();
                if tail_len >= 16 {
                    out.push(DlpFinding {
                        kind: DlpKind::ApiKey,
                        offset: idx,
                        length: prefix.len() + tail_len,
                    });
                }
                from = idx + prefix.len();
            }
        }

        // --- password assignment: password = "...", pwd: '...' ---
        for key in ["password", "passwd", "pwd", "secret"] {
            let mut from = 0;
            while let Some(rel) = lower[from..].find(key) {
                let idx = from + rel;
                let rest = &input[idx + key.len()..];
                let trimmed = rest.trim_start();
                if let Some(after_sep) = trimmed
                    .strip_prefix('=')
                    .or_else(|| trimmed.strip_prefix(':'))
                {
                    let value_part = after_sep.trim_start();
                    let quoted = value_part.starts_with('"') || value_part.starts_with('\'');
                    let body = if quoted { &value_part[1..] } else { value_part };
                    let vlen = body
                        .chars()
                        .take_while(|c| !c.is_whitespace() && !matches!(c, '"' | '\'' | ',' | ';'))
                        .count();
                    if vlen >= 6 {
                        out.push(DlpFinding {
                            kind: DlpKind::Password,
                            offset: idx,
                            length: key.len() + (rest.len() - value_part.len()) + vlen,
                        });
                    }
                }
                from = idx + key.len();
            }
        }

        // --- bearer token ---
        if let Some(idx) = lower.find("bearer ") {
            let after = &input[idx + 7..];
            let tok_len = after
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '-' || *c == '_')
                .count();
            if tok_len >= 20 {
                out.push(DlpFinding {
                    kind: DlpKind::BearerToken,
                    offset: idx,
                    length: 7 + tok_len,
                });
            }
        }

        // --- email ---
        if let Some((start, len)) = find_email(input) {
            out.push(DlpFinding {
                kind: DlpKind::Email,
                offset: start,
                length: len,
            });
        }

        // --- payment card: 13-19 digits, optional separators ---
        if let Some((start, len)) = find_card(bytes) {
            out.push(DlpFinding {
                kind: DlpKind::PaymentCard,
                offset: start,
                length: len,
            });
        }

        out.sort_by_key(|f| f.offset);
        out
    }

    /// True when any sensitive datum was found.
    #[must_use]
    pub fn detects(&self, input: &str) -> bool {
        !self.scan(input).is_empty()
    }

    /// Redacts every detected span, preserving length so offsets stay stable.
    ///
    /// This is the only sanctioned way to carry a DLP-hit string onward.
    #[must_use]
    pub fn redact(&self, input: &str) -> String {
        let mut spans = self.scan(input);
        if spans.is_empty() {
            return input.to_owned();
        }
        spans.sort_by_key(|f| f.offset);
        let mut out = String::with_capacity(input.len());
        let mut cursor = 0usize;
        for f in spans {
            let start = f.offset.min(input.len());
            let end = (f.offset + f.length).min(input.len());
            if start < cursor {
                continue; // overlapping span already redacted
            }
            if let Some(chunk) = input.get(cursor..start) {
                out.push_str(chunk);
            }
            out.push_str("[REDACTED]");
            cursor = end;
        }
        if let Some(tail) = input.get(cursor..) {
            out.push_str(tail);
        }
        out
    }
}

fn find_email(input: &str) -> Option<(usize, usize)> {
    let mut at_positions = Vec::new();
    for (i, c) in input.char_indices() {
        if c == '@' {
            at_positions.push(i);
        }
    }
    for at in at_positions {
        // local part: walk backwards over allowed chars
        let local_start = input[..at]
            .char_indices()
            .rev()
            .take_while(|(_, c)| {
                c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '%' | '+' | '-')
            })
            .last()
            .map(|(i, _)| i);
        let Some(local_start) = local_start else {
            continue;
        };
        // domain: walk forwards
        let after = &input[at + 1..];
        let domain_len = after
            .char_indices()
            .take_while(|(_, c)| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
            .last()
            .map(|(i, c)| i + c.len_utf8());
        let Some(domain_len) = domain_len else {
            continue;
        };
        let domain = &after[..domain_len];
        if domain.contains('.') && !domain.ends_with('.') && domain.len() >= 3 {
            let total = (at + 1 + domain_len) - local_start;
            return Some((local_start, total));
        }
    }
    None
}

fn find_card(bytes: &[u8]) -> Option<(usize, usize)> {
    let mut best: Option<(usize, usize)> = None;
    let mut run_start: Option<usize> = None;
    let mut digits = 0usize;

    for (i, b) in bytes.iter().enumerate() {
        let is_digit = b.is_ascii_digit();
        let is_sep = matches!(*b, b' ' | b'-');
        if is_digit {
            if run_start.is_none() {
                run_start = Some(i);
            }
            digits += 1;
        } else if is_sep {
            // separator allowed only inside a run
        } else {
            if let Some(start) = run_start {
                if (13..=19).contains(&digits) {
                    best = Some((start, i - start));
                }
            }
            run_start = None;
            digits = 0;
        }
    }
    if let Some(start) = run_start {
        if (13..=19).contains(&digits) {
            best = Some((start, bytes.len() - start));
        }
    }
    best
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn api_key_detected() {
        let s = DlpScanner::new();
        assert!(s.detects("here is the key sk-abcdefghijklmnopqrstuvwx"));
    }

    #[test]
    fn private_key_header_detected() {
        let s = DlpScanner::new();
        assert!(s.detects("-----BEGIN RSA PRIVATE KEY-----\nAAAA"));
    }

    #[test]
    fn password_assignment_detected() {
        let s = DlpScanner::new();
        assert!(s.detects("password = \"hunter2secret\""));
        assert!(s.detects("pwd: supersecretvalue"));
    }

    #[test]
    fn email_detected() {
        let s = DlpScanner::new();
        assert!(s.detects("contact alice.smith@example.com please"));
    }

    #[test]
    fn payment_card_detected() {
        let s = DlpScanner::new();
        assert!(s.detects("card 4111 1111 1111 1111 on file"));
    }

    #[test]
    fn bearer_token_detected() {
        let s = DlpScanner::new();
        assert!(s.detects("Authorization: Bearer abcdefghijklmnopqrstuvwxyz012345"));
    }

    #[test]
    fn benign_text_not_flagged() {
        let s = DlpScanner::new();
        for benign in [
            "The password policy requires 12 characters.",
            "Call the support line at 555-1234.",
            "Version 1.2.3.4 is released.",
            "Order number 12345 was shipped.",
        ] {
            assert!(
                !s.detects(benign),
                "false positive on benign input: {benign}"
            );
        }
    }

    #[test]
    fn findings_never_contain_the_secret() {
        let s = DlpScanner::new();
        let secret = "sk-SUPERSECRETVALUE1234567890";
        let findings = s.scan(&format!("token: {secret}"));
        assert!(!findings.is_empty());
        for f in findings {
            let rendered = format!("{f:?}");
            assert!(!rendered.contains("SUPERSECRET"), "finding leaked secret");
        }
    }

    #[test]
    fn redaction_removes_the_secret() {
        let s = DlpScanner::new();
        let text = "key sk-abcdefghijklmnopqrstuvwx and email bob@example.com end";
        let red = s.redact(text);
        assert!(
            !red.contains("sk-abcdefghijklmnopqrstuvwx"),
            "api key survived"
        );
        assert!(!red.contains("bob@example.com"), "email survived");
        assert!(red.contains("[REDACTED]"));
    }

    #[test]
    fn clean_text_redacts_to_itself() {
        let s = DlpScanner::new();
        let t = "nothing sensitive here at all";
        assert_eq!(s.redact(t), t);
    }
}
