//! Pure logic for the sealed signer: policy validation, spend rules and the
//! daily ledger. Nothing here touches the host, so it all runs under
//! `cargo test`.

use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;

use serde::{Deserialize, Serialize};

pub const POLICY_MAP_TAIL: &str = "policy";
pub const LEDGER_MAP_TAIL: &str = "ledger";

/// The spending policy a user enrolls for themselves. Hex-encoded agent DIDs
/// in `agents` may drive `authorize` on the user's behalf; everyone else is
/// refused before any rule is evaluated.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpendingPolicy {
    pub currency: String,
    pub per_tx_limit_cents: u64,
    pub daily_limit_cents: u64,
    /// Payees the policy permits, lowercased. The stored list is never
    /// returned to a caller — only membership is asked.
    pub allowlisted_payees: BTreeSet<String>,
    /// Hex-encoded DIDs allowed to run `authorize` on this user's behalf.
    pub agents: BTreeSet<String>,
    pub active: bool,
    pub created_on: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorizeInput {
    pub amount_cents: u64,
    pub payee: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DayLedger {
    /// UTC date the day's spending belongs to, `YYYY-MM-DD`.
    pub date: String,
    pub spent_cents: u64,
}

impl DayLedger {
    /// The day's spend if the ledger is still current, else zero — yesterday's
    /// total never counts against today's limit.
    pub fn spent_cents_if_day(&self, today: &str) -> u64 {
        if self.date == today {
            self.spent_cents
        } else {
            0
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignerError {
    NoCallingUser,
    DelegatedCallerNotAllowed,
    AgentNotAllowlisted,
    InvalidInput(String),
    InvalidPolicy(String),
    CorruptPolicy,
    NoPolicy,
    PolicyInactive,
}

impl fmt::Display for SignerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoCallingUser => f.write_str("no calling user: call this contract through an authenticated T3N session"),
            Self::DelegatedCallerNotAllowed => f.write_str("only the user can do this for themselves; an agent cannot"),
            Self::AgentNotAllowlisted => f.write_str("this agent is not allow-listed in the spending policy"),
            Self::InvalidInput(e) => write!(f, "invalid input: {e}"),
            Self::InvalidPolicy(e) => write!(f, "invalid policy: {e}"),
            Self::CorruptPolicy => f.write_str("stored policy could not be read"),
            Self::NoPolicy => f.write_str("no spending policy enrolled for this user"),
            Self::PolicyInactive => f.write_str("spending policy is not active"),
        }
    }
}

impl From<SignerError> for String {
    fn from(e: SignerError) -> String {
        e.to_string()
    }
}

/// `enroll` and `revoke`: only the user, acting for themselves.
pub fn self_only_key(calling_user: Option<&[u8]>, is_delegated: bool) -> Result<Vec<u8>, SignerError> {
    let user = calling_user.ok_or(SignerError::NoCallingUser)?;
    if is_delegated {
        return Err(SignerError::DelegatedCallerNotAllowed);
    }
    Ok(record_key(user))
}

/// The policy/ledger key of the subject — the user on whose behalf the call
/// runs. On a delegated call the host sets `calling-user-did` to the user, so
/// an agent can only ever reach the policy of whoever granted it.
pub fn subject_key(calling_user: Option<&[u8]>) -> Result<Vec<u8>, SignerError> {
    calling_user.map(record_key).ok_or(SignerError::NoCallingUser)
}

pub fn record_key(did: &[u8]) -> Vec<u8> {
    hex::encode(did).into_bytes()
}

/// On a delegated call the acting agent must itself be allow-listed in the
/// subject's policy. Direct calls pass through — the user is their own
/// authority.
pub fn check_agent(policy: &SpendingPolicy, authenticated: Option<&[u8]>, is_delegated: bool) -> Result<(), SignerError> {
    if !is_delegated {
        return Ok(());
    }
    let agent = authenticated.ok_or(SignerError::NoCallingUser)?;
    let hex_agent = record_key(agent);
    let agent_hex = String::from_utf8(hex_agent).map_err(|_| SignerError::CorruptPolicy)?;
    if policy.agents.contains(&agent_hex) {
        Ok(())
    } else {
        Err(SignerError::AgentNotAllowlisted)
    }
}

pub fn parse_policy(bytes: &[u8]) -> Result<SpendingPolicy, SignerError> {
    let policy: SpendingPolicy = serde_json::from_slice(bytes)
        .map_err(|e| SignerError::InvalidPolicy(format!("not a spending policy (line {}, column {})", e.line(), e.column())))?;
    validate_policy(&policy)?;
    Ok(policy)
}

fn validate_policy(p: &SpendingPolicy) -> Result<(), SignerError> {
    let bad = |why: &str| Err(SignerError::InvalidPolicy(why.to_string()));
    if p.currency.len() != 3 || !p.currency.bytes().all(|b| b.is_ascii_uppercase()) {
        return bad("currency: must be a three-letter ISO 4217 code, e.g. USD");
    }
    if p.per_tx_limit_cents == 0 {
        return bad("per_tx_limit_cents: must be greater than zero");
    }
    if p.daily_limit_cents < p.per_tx_limit_cents {
        return bad("daily_limit_cents: must be at least per_tx_limit_cents");
    }
    if p.allowlisted_payees.is_empty() {
        return bad("allowlisted_payees: must contain at least one payee");
    }
    if !p.allowlisted_payees.iter().all(|s| !s.trim().is_empty()) {
        return bad("allowlisted_payees: entries must not be empty");
    }
    if !p.agents.iter().all(|s| is_hex_did(s)) {
        return bad("agents: entries must be hex-encoded DIDs");
    }
    if parse_date(&p.created_on).is_none() {
        return bad("created_on: must be a date in YYYY-MM-DD form");
    }
    Ok(())
}

pub fn parse_authorize(bytes: &[u8]) -> Result<AuthorizeInput, SignerError> {
    let input: AuthorizeInput = serde_json::from_slice(bytes).map_err(|e| SignerError::InvalidInput(e.to_string()))?;
    if input.amount_cents == 0 {
        return Err(SignerError::InvalidInput("amount_cents: must be greater than zero".to_string()));
    }
    if input.payee.trim().is_empty() {
        return Err(SignerError::InvalidInput("payee: must not be empty".to_string()));
    }
    Ok(input)
}

/// The heart of the sealed signer: every reason a spend may be refused, and
/// the ledger update when it is allowed. Returns the decision plus the
/// ledger as it must stand afterwards (`None` when nothing was spent).
pub fn decide(
    policy: &SpendingPolicy,
    input: &AuthorizeInput,
    ledger: &DayLedger,
    today: &str,
) -> (bool, Vec<String>, Option<DayLedger>) {
    let mut reasons = Vec::new();

    if !policy.active {
        reasons.push("policy_inactive".to_string());
    }
    let payee = input.payee.trim().to_lowercase();
    if !policy.allowlisted_payees.contains(&payee) {
        reasons.push("payee_not_allowlisted".to_string());
    }
    if input.amount_cents > policy.per_tx_limit_cents {
        reasons.push("over_per_tx_limit".to_string());
    }
    let spent_today = if ledger.date == today { ledger.spent_cents } else { 0 };
    if spent_today + input.amount_cents > policy.daily_limit_cents {
        reasons.push("over_daily_limit".to_string());
    }

    if !reasons.is_empty() {
        return (false, reasons, None);
    }
    let updated = DayLedger {
        date: today.to_string(),
        spent_cents: spent_today + input.amount_cents,
    };
    (true, Vec::new(), Some(updated))
}

fn is_hex_did(s: &str) -> bool {
    s.len() % 2 == 0 && !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit())
}

pub type Date = (i64, u32, u32);

pub fn parse_date(s: &str) -> Option<Date> {
    let b = s.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    let y: i64 = s[0..4].parse().ok()?;
    let m: u32 = s[5..7].parse().ok()?;
    let d: u32 = s[8..10].parse().ok()?;
    if !(1..=12).contains(&m) || d == 0 || d > days_in_month(y, m) {
        return None;
    }
    Some((y, m, d))
}

fn days_in_month(y: i64, m: u32) -> u32 {
    match m {
        2 if (y % 4 == 0 && y % 100 != 0) || y % 400 == 0 => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Days since 1970-01-01 to a civil date (Howard Hinnant's algorithm).
pub fn civil_from_days(z: i64) -> Date {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy() -> SpendingPolicy {
        let mut payees = BTreeSet::new();
        payees.insert("0xabc0000000000000000000000000000000000001".to_string());
        payees.insert("vendor.example/payroll".to_string());
        let mut agents = BTreeSet::new();
        agents.insert("aabb".to_string());
        SpendingPolicy {
            currency: "USD".to_string(),
            per_tx_limit_cents: 5_000,
            daily_limit_cents: 20_000,
            allowlisted_payees: payees,
            agents,
            active: true,
            created_on: "2026-12-24".to_string(),
        }
    }

    #[test]
    fn allows_within_limits_for_allowlisted_agent() {
        let p = policy();
        let ledger = DayLedger::default();
        let input = AuthorizeInput {
            amount_cents: 2_500,
            payee: "0xABC0000000000000000000000000000000000001".to_string(),
        };
        let (allowed, reasons, update) = decide(&p, &input, &ledger, "2026-12-24");
        assert!(allowed, "reasons: {reasons:?}");
        assert_eq!(update.unwrap().spent_cents, 2_500);
    }

    #[test]
    fn refuses_unknown_payee_and_reports_reason() {
        let p = policy();
        let input = AuthorizeInput {
            amount_cents: 100,
            payee: "0xdead".to_string(),
        };
        let (allowed, reasons, update) = decide(&p, &input, &DayLedger::default(), "2026-12-24");
        assert!(!allowed);
        assert_eq!(reasons, vec!["payee_not_allowlisted".to_string()]);
        assert!(update.is_none());
    }

    #[test]
    fn daily_limit_spans_across_days() {
        let p = policy();
        // Yesterday's spend must not count today.
        let ledger = DayLedger {
            date: "2026-12-23".to_string(),
            spent_cents: 19_000,
        };
        let input = AuthorizeInput {
            amount_cents: 1_000,
            payee: "vendor.example/payroll".to_string(),
        };
        let (allowed, reasons, _) = decide(&p, &input, &ledger, "2026-12-24");
        assert!(allowed, "reasons: {reasons:?}");
        // Same-day spend pushing over the limit is refused.
        let ledger = DayLedger {
            date: "2026-12-24".to_string(),
            spent_cents: 19_500,
        };
        let (allowed, reasons, _) = decide(&p, &input, &ledger, "2026-12-24");
        assert!(!allowed);
        assert!(reasons.contains(&"over_daily_limit".to_string()));
    }

    #[test]
    fn inactive_policy_refuses_every_spend() {
        let mut p = policy();
        p.active = false;
        let input = AuthorizeInput {
            amount_cents: 1,
            payee: "0xabc0000000000000000000000000000000000001".to_string(),
        };
        let (allowed, reasons, _) = decide(&p, &input, &DayLedger::default(), "2026-12-24");
        assert!(!allowed);
        assert!(reasons.contains(&"policy_inactive".to_string()));
    }

    #[test]
    fn allowlisted_agent_passes_stranger_does_not() {
        let p = policy();
        check_agent(&p, Some(&[0xaa, 0xbb]), true).expect("allow-listed agent");
        let e = check_agent(&p, Some(&[0x11, 0x22]), true).unwrap_err();
        assert_eq!(e, SignerError::AgentNotAllowlisted);
        // Direct calls need no listing.
        check_agent(&p, None, false).expect("direct call");
    }

    #[test]
    fn policy_validation_catches_bad_fields() {
        let mut p = policy();
        p.daily_limit_cents = 1_000;
        assert!(parse_policy(&serde_json::to_vec(&p).unwrap()).is_err());
        let mut p = policy();
        p.currency = "usd".to_string();
        assert!(parse_policy(&serde_json::to_vec(&p).unwrap()).is_err());
        let mut p = policy();
        p.agents = BTreeSet::new();
        p.agents.insert("zzzz".to_string());
        assert!(parse_policy(&serde_json::to_vec(&p).unwrap()).is_err());
    }
}
