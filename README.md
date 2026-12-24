# SealedSigner 🔒

**An on-chain agent that executes spends without ever seeing a key — the policy is the authority.**

Built on the [Terminal 3 (T3N) Agent Developer Kit](https://terminal3.io/products/agent-developer-kit): a TEE contract where a user enrolls a **spending policy**, and AI agents they allow-list ask one question — *"may this spend go through?"* — and get a yes/no answer. The agent never sees the payee allow-list, never holds credentials, and cannot exceed the limits the user set.

## Why

AI agents that move money have a key-management problem: either the agent holds the user's key (catastrophic blast radius) or a human babysits every transaction (no automation). SealedSigner splits the difference cryptographically:

- The **user** enrolls a policy: per-transaction limit, daily limit, allow-listed payees, allow-listed agent DIDs.
- The **agent** (an org agent with its own T3N DID and its own credit balance) sends an `authorize` request: `{amount_cents, payee}`.
- The **TEE contract** evaluates the request inside the enclave and answers `allowed: true/false` with refusal reasons — the payee list itself never leaves the enclave.
- Every allowed spend advances a **daily ledger** sealed in the enclave; yesterday's spend never counts against today's limit.
- A stranger agent — even one granted the function by mistake — is refused by the contract itself because its DID is not in the policy's `agents` list.

The agent proves intent to the host; the contract proves the spend fits the policy. Neither has to trust the other.

## Architecture

```
┌────────────┐   authorize(amount, payee)   ┌─────────────────────────────┐
│  AI Agent  │ ───────────────────────────► │  T3N Node (Session API)     │
│  own DID   │   X-T3N-Api-Key + pii_did    │  checks delegation grant    │
└────────────┘                              └──────────────┬──────────────┘
                                                           │ calling_user_did = user
                                                           │ authenticated_did = agent
                                                           ▼
                                            ┌─────────────────────────────┐
                                            │  SealedSigner WASM (TEE)    │
                                            │  policy map  z:<tid>:policy │
                                            │  ledger map  z:<tid>:ledger │
                                            │  decide(): yes/no + reasons │
                                            └─────────────────────────────┘
```

- `enroll` / `revoke` — **user only** (refused on delegated calls): write/delete their own policy.
- `authorize` — user, or an allow-listed agent via delegation (`pii_did` = user, `authenticated_did` = agent). In-band decision; daily ledger advances on `allowed`.
- `status` — agent-visible shape of the policy: limits and today's position. **Never** the payee list.

## Repo layout

```
quickstart.ts            # full walkthrough: org → agent → fund → register → enroll → grant → authorize
sealed-signer/           # the TEE contract (Rust → WASM component, wasm32-wasip2)
  src/logic.rs           # pure policy logic — unit-tested natively (`cargo test`)
  src/lib.rs             # WIT guest: dispatch + KV + logging, no values ever returned
  wit/world.wit          # z:sealed-signer@0.1.0 — tenant-base world (no HTTP)
```

## Run it

```bash
# 1. Claim test credits at https://terminal3.io/claim-page (key shown once — save it)
export T3N_API_KEY="t3n_key_..."

npm install
npx tsx quickstart.ts                       # connect → prints tenantDid

npx tsx quickstart.ts --org                 # create org → export ORG_DID
npx tsx quickstart.ts --agent               # create agent → export AGENT_DID AGENT_API_KEY
npx tsx quickstart.ts --fund                # fund agent 5 credits (agent pays its own calls)
npx tsx quickstart.ts --register            # register WASM + private policy/ledger maps
npx tsx quickstart.ts --enroll              # enroll your spending policy (self call)
npx tsx quickstart.ts --grant               # grant agent authorize+status, nothing else

npx tsx quickstart.ts --authorize 2500      # agent asks: $25.00 to a payee → allowed
npx tsx quickstart.ts --deny-test           # agent asks: $9,999.99 → allowed:false in-band
npx tsx quickstart.ts --status              # limits + today's position, no payee list
npx tsx quickstart.ts --log                 # activity log — the audit trail
```

## The security story

| Attack | Defense |
|---|---|
| Agent runs off with the key | Agent has no key — its API key is an identity, not spending authority |
| Compromised agent drains funds | Per-tx + daily limits enforced inside the TEE, ledger sealed |
| Agent calls an unknown payee | Payee allow-list checked in-enclave; the list never leaves it |
| Rogue/mistakenly-granted agent | Contract checks `authenticated_did` against the policy's agent list |
| Agent reads the policy | `authorize`/`status` never return stored values — only decisions |
| Yesterday's spend hides today's | Ledger is date-keyed; a new UTC day starts at zero |

## Verified on T3N testnet

Every step below was executed end-to-end on `testnet` (Dec 24, 2026):

```
--register  → registered z:<tenant>:signer as contract id 1407 (+ private policy/ledger maps)
--enroll    → enroll: { enrolled: true }
--grant     → granted <agent-did> → z:<tenant>:signer:{authorize,status}
--authorize → {"allowed":true,"spent_today_cents":2500,"reasons":[],
               "remaining_today_cents":17500}          ($25.00 spend approved)
--deny-test → {"allowed":false,"spent_today_cents":2500,
               "reasons":["over_per_tx_limit","over_daily_limit"],
               "remaining_today_cents":17500}          ($9,999.99 refused in-band)
--status    → {"active":true,"currency":"USD","spent_today_cents":2500,
               "daily_limit_cents":20000,"per_tx_limit_cents":5000,
               "remaining_today_cents":17500}          (no payee list exposed)
--log       → agent <did> for <user-did> authorize success
              { decision: 'true'/'false', delegated: 'true', signer_op: 'authorize' }
```

- 6/6 native unit tests pass (`cargo test` in `sealed-signer/`)
- The activity log is the audit trail: every delegated decision recorded on the node with `delegated: true`.

---
Built for the **T3 Build+Scale Agent Micro Grant** — Terminal 3 ADK, December 2026.
