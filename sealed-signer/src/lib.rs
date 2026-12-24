//! `z:<tenant>:policy` / `z:<tenant>:ledger` — the sealed signer. A user
//! enrolls a spending policy; agents they allow-list may ask "may this spend
//! go through?" and the contract answers yes/no, advancing a daily ledger on
//! every allowed spend. The agent never sees the payee allow-list and never
//! holds a key — the policy IS the authority.
//!
//! Maps (create before first use, read/write for this contract only):
//! - `policy`: `hex(calling-user DID)` → the user's SpendingPolicy as JSON.
//! - `ledger`: `hex(calling-user DID)` → today's DayLedger as JSON.

extern crate alloc;

pub mod logic;

#[cfg(target_arch = "wasm32")]
mod guest {
    use alloc::format;
    use alloc::string::String;
    use alloc::vec::Vec;

    use serde_json::json;

    use super::logic::{self, SignerError};

    wit_bindgen::generate!({
        world: "sealed-signer",
        path: "wit",
        generate_all,
    });

    use exports::z::sealed_signer::contracts::{GenericInput, Guest};
    use host::interfaces::{kv_store, logging};
    use host::tenant::tenant_context;

    fn policy_map() -> String {
        format!("z:{}:{}", hex::encode(tenant_context::tenant_did()), logic::POLICY_MAP_TAIL)
    }

    fn ledger_map() -> String {
        format!("z:{}:{}", hex::encode(tenant_context::tenant_did()), logic::LEDGER_MAP_TAIL)
    }

    fn input(req: &GenericInput) -> Result<&[u8], String> {
        req.input.as_deref().ok_or_else(|| SignerError::InvalidInput("missing input".to_string()).to_string())
    }

    fn reply(value: serde_json::Value) -> Result<Vec<u8>, String> {
        serde_json::to_vec(&value).map_err(|e| e.to_string())
    }

    fn today() -> String {
        let (y, m, d) = logic::civil_from_days((tenant_context::cluster_timestamp_secs() / 86_400) as i64);
        format!("{y:04}-{m:02}-{d:02}")
    }

    fn load_policy(key: &[u8]) -> Result<logic::SpendingPolicy, String> {
        let bytes = kv_store::get(&policy_map(), key)?.ok_or_else(|| String::from(logic::SignerError::NoPolicy))?;
        logic::parse_policy(&bytes).map_err(|e| e.to_string())
    }

    fn load_ledger(key: &[u8]) -> Result<logic::DayLedger, String> {
        match kv_store::get(&ledger_map(), key)? {
            Some(bytes) => serde_json::from_slice(&bytes).map_err(|_| String::from(logic::SignerError::CorruptPolicy)),
            None => Ok(logic::DayLedger::default()),
        }
    }

    struct Component;

    impl Guest for Component {
        fn enroll(req: GenericInput) -> Result<Vec<u8>, String> {
            let key = logic::self_only_key(tenant_context::calling_user_did().as_deref(), tenant_context::is_delegated())
                .map_err(|e| e.to_string())?;
            let mut policy = logic::parse_policy(input(&req)?).map_err(|e| e.to_string())?;
            policy.created_on = today();
            let bytes = serde_json::to_vec(&policy).map_err(|e| e.to_string())?;
            kv_store::put(&policy_map(), &key, &bytes)?;
            // Never log a value, only that something happened.
            logging::info("enroll: spending policy saved")?;
            reply(json!({
                "enrolled": true,
                "custom": { "signer_op": "enroll", "agents_listed": policy.agents.len().to_string() },
            }))
        }

        fn authorize(req: GenericInput) -> Result<Vec<u8>, String> {
            let subject = tenant_context::calling_user_did().ok_or_else(|| String::from(SignerError::NoCallingUser))?;
            let key = logic::subject_key(Some(&subject)).map_err(|e| e.to_string())?;
            let spend = logic::parse_authorize(input(&req)?).map_err(|e| e.to_string())?;
            let policy = load_policy(&key)?;
            // The acting agent must itself be allow-listed in the policy.
            logic::check_agent(&policy, tenant_context::authenticated_did().as_deref(), tenant_context::is_delegated())
                .map_err(|e| e.to_string())?;
            let ledger = load_ledger(&key)?;
            let day = today();
            let (allowed, reasons, update) = logic::decide(&policy, &spend, &ledger, &day);
            if let Some(updated) = &update {
                let bytes = serde_json::to_vec(updated).map_err(|e| e.to_string())?;
                kv_store::put(&ledger_map(), &key, &bytes)?;
            }
            logging::info(&format!("authorize: decision={allowed}"))?;
            let spent_today = ledger.spent_cents_if_day(&day) + u64::from(allowed) * spend.amount_cents;
            reply(json!({
                "allowed": allowed,
                "reasons": reasons,
                "spent_today_cents": spent_today,
                "remaining_today_cents": policy.daily_limit_cents.saturating_sub(spent_today),
                "custom": {
                    "signer_op": "authorize",
                    "decision": allowed.to_string(),
                    "delegated": tenant_context::is_delegated().to_string(),
                },
            }))
        }

        fn revoke(_req: GenericInput) -> Result<Vec<u8>, String> {
            let key = logic::self_only_key(tenant_context::calling_user_did().as_deref(), tenant_context::is_delegated())
                .map_err(|e| e.to_string())?;
            let deleted_policy = kv_store::delete(&policy_map(), &key)?;
            let deleted_ledger = kv_store::delete(&ledger_map(), &key)?;
            logging::info("revoke: spending policy deleted")?;
            reply(json!({
                "deleted_policy": deleted_policy,
                "deleted_ledger": deleted_ledger,
                "custom": { "signer_op": "revoke" },
            }))
        }

        fn status(_req: GenericInput) -> Result<Vec<u8>, String> {
            let key = logic::subject_key(tenant_context::calling_user_did().as_deref()).map_err(|e| e.to_string())?;
            let policy = load_policy(&key)?;
            let ledger = load_ledger(&key)?;
            let day = today();
            let spent_today = ledger.spent_cents_if_day(&day);
            // The payee allow-list is never returned — only the agent-visible
            // shape of the policy: limits and today's position.
            reply(json!({
                "active": policy.active,
                "currency": policy.currency,
                "per_tx_limit_cents": policy.per_tx_limit_cents,
                "daily_limit_cents": policy.daily_limit_cents,
                "spent_today_cents": spent_today,
                "remaining_today_cents": policy.daily_limit_cents.saturating_sub(spent_today),
                "custom": { "signer_op": "status" },
            }))
        }
    }

    export!(Component);
}
