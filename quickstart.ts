// SealedSigner — T3N ADK walkthrough, adapted from the official quickstart.
// Flags: --org --agent --fund --register --enroll --grant --authorize --status --log --deny-test
// Every call runs on testnet; the agent pays its own calls.
import {
  T3nClient,
  TenantClient,
  setEnvironment,
  loadWasmComponent,
  resolveTrustAnchor,
  eth_get_address,
  metamask_sign,
  createEthAuthInput,
  getNodeUrl,
  getContractVersion,
  fanOutGrant,
  invoke,
  toBaseUnits,
  createOrgDataClientFromSession,
  type BoundGrant,
} from "@terminal3/t3n-sdk";
import { readFile } from "fs/promises";

setEnvironment("testnet");

const T3N_API_KEY = process.env.T3N_API_KEY!;
if (!T3N_API_KEY) {
  console.error("export T3N_API_KEY first");
  process.exit(1);
}

const CONTRACT_TAIL = "signer";
const CONTRACT_VERSION = "0.1.0";
const WASM_PATH = "sealed-signer/target/wasm32-wasip2/release/sealed_signer.wasm";

// --- connect & authenticate (every run) -------------------------------------
const wasmComponent = await loadWasmComponent();
const address = eth_get_address(T3N_API_KEY);

const t3n = new T3nClient({
  trustAnchor: await resolveTrustAnchor("testnet"),
  wasmComponent,
  handlers: {
    EthSign: metamask_sign(address, undefined, T3N_API_KEY),
  },
});

await t3n.handshake();
const did = await t3n.authenticate(createEthAuthInput(address));
const tenantDid = did.value; // did:t3n:... — the org admin / contract owner
console.log("Connected as:", tenantDid);

const tenantId = tenantDid.slice("did:t3n:".length);
const contractName = `z:${tenantId}:${CONTRACT_TAIL}`;
const contractVersion = await getContractVersion(getNodeUrl(), contractName).catch(() => CONTRACT_VERSION);

// --- tenant client (contract & map management) -------------------------------
const tenant = new TenantClient({
  t3n,
  baseUrl: getNodeUrl(),
  tenantDid,
});
await tenant.tenant.me();
console.log("TenantClient ready.");

// --- organisation & agents ---------------------------------------------------
let orgDid = process.env.ORG_DID;
if (process.argv.includes("--org") && !orgDid) {
  orgDid = (await t3n.createOrganisation("SealedSigner")).value;
  console.log(`Created organisation ${orgDid} — run: export ORG_DID="${orgDid}"`);
}

let agentDid = process.env.AGENT_DID;
if (process.argv.includes("--agent") && orgDid && !agentDid) {
  const agent = await t3n.createAgent(orgDid, "SealedSigner Agent");
  agentDid = agent.agentDid.value;
  console.log(`Created agent ${agentDid}`);
  console.log(`run: export AGENT_DID="${agentDid}" AGENT_API_KEY="${agent.apiKey}"`);
}

if (process.argv.includes("--fund") && agentDid) {
  const amt = Number(process.argv[process.argv.indexOf("--fund") + 1] ?? 5);
  await t3n.fundAgent(agentDid, toBaseUnits(amt)); // credits from own balance
  console.log(`Funded ${agentDid} with ${amt} credits`);
}

// --- register contract + maps ------------------------------------------------
if (process.argv.includes("--register")) {
  let contractId: number | undefined;
  try {
    const result = await tenant.contracts.register({
      tail: CONTRACT_TAIL,
      version: CONTRACT_VERSION,
      wasm: await readFile(WASM_PATH),
    });
    contractId = result.contract_id;
    console.log(`registered ${contractName} as contract id ${contractId} — save it: CONTRACT_ID=${contractId}`);
  } catch (err) {
    if (!/not higher than current version/i.test(String((err as Error).message))) throw err;
    console.log(`${contractName} ${CONTRACT_VERSION} is already registered. Raise CONTRACT_VERSION for a new build.`);
  }

  if (contractId !== undefined) {
    const acl = { writers: { only: [contractId] }, readers: { only: [contractId] } };
    for (const mapTail of ["policy", "ledger"]) {
      try {
        await tenant.maps.create({ tail: mapTail, visibility: "private", ...acl });
        console.log(`created map z:${tenantId}:${mapTail} for contract id ${contractId}`);
      } catch (err) {
        if (!/already.?exists/i.test(String((err as Error).message))) throw err;
        await tenant.maps.update(mapTail, acl);
        console.log(`map z:${tenantId}:${mapTail} already existed — now granted to contract id ${contractId}`);
      }
    }
  }
}

// --- enroll policy (self call, as the user) ----------------------------------
if (process.argv.includes("--enroll")) {
  // agents list = hex tails of the DIDs allowed to drive authorize
  const agents = (process.env.AGENT_DID ? [process.env.AGENT_DID.replace("did:t3n:", "")] : []).concat(
    (process.env.EXTRA_AGENTS ?? "").split(",").filter(Boolean),
  );
  const policy = {
    currency: "USD",
    per_tx_limit_cents: 5_000, // $50.00 per transaction
    daily_limit_cents: 20_000, // $200.00 per UTC day
    allowlisted_payees: [
      "0xabc0000000000000000000000000000000000001",
      "vendor.example/payroll",
    ],
    agents,
    active: true,
    created_on: new Date().toISOString().slice(0, 10),
  };
  const stored = await t3n.executeAndDecode({
    contract_id: contractName,
    contract_version: contractVersion,
    function_name: "enroll",
    input: policy,
  });
  console.log("enroll:", stored); // { enrolled: true }
}

// --- grant the agent authorize + status, nothing else -------------------------
if (process.argv.includes("--grant") && agentDid) {
  await t3n.updateMemberDelegation(
    fanOutGrant<BoundGrant>(
      {
        grantee: agentDid,
        contract_id: contractName,
        scopes: [], // the signer reads only its own maps, no profile paths
        allowed_hosts: [], // no outbound calls
      },
      ["authorize", "status"],
    ),
  );
  console.log(`granted ${agentDid} → ${contractName}:{authorize,status}`);
}

// --- agent calls (agent's own API key, pii_did = the user) --------------------
const AGENT_API_KEY = process.env.AGENT_API_KEY!;

if (process.argv.includes("--authorize")) {
  // usage: --authorize <amount_cents> <payee>
  const amount = Number(process.argv[process.argv.indexOf("--authorize") + 1] ?? 2500);
  const payee = process.argv[process.argv.indexOf("--authorize") + 2] ?? "0xabc0000000000000000000000000000000000001";
  const result = await invoke({
    baseUrl: getNodeUrl(),
    apiKey: AGENT_API_KEY,
    request: {
      contract_id: contractName,
      contract_version: contractVersion,
      function_name: "authorize",
      pii_did: tenantDid,
      input: { amount_cents: amount, payee },
    },
  });
  console.log("authorize:", JSON.stringify(result));
}

if (process.argv.includes("--status")) {
  const result = await invoke({
    baseUrl: getNodeUrl(),
    apiKey: AGENT_API_KEY,
    request: {
      contract_id: contractName,
      contract_version: contractVersion,
      function_name: "status",
      pii_did: tenantDid,
      input: {},
    },
  });
  console.log("status:", JSON.stringify(result));
}

// --- negative test: an over-limit spend must be refused in-band ---------------
if (process.argv.includes("--deny-test")) {
  // The allow-listed agent asks for a $9,999.99 spend — far over both limits.
  // The contract answers allowed:false in-band; nothing throws.
  const result = await invoke({
    baseUrl: getNodeUrl(),
    apiKey: AGENT_API_KEY,
    request: {
      contract_id: contractName,
      contract_version: contractVersion,
      function_name: "authorize",
      pii_did: tenantDid,
      input: { amount_cents: 999_999, payee: "0xabc0000000000000000000000000000000000001" },
    },
  });
  console.log("deny-test (expect allowed:false):", JSON.stringify(result));
}

// --- activity log (traction evidence) -----------------------------------------
if (process.argv.includes("--log")) {
  const page = await t3n.getActivityLog({ limit: 50, custom: { signer_op: "authorize" } });
  for (const e of page.entries) {
    console.log(e.caller_type, e.actor, "for", e.on_behalf_of, e.function, e.outcome, e.custom);
  }
}

// --- agent roster ---------------------------------------------------------------
if (process.argv.includes("--agents") && orgDid) {
  const orgData = createOrgDataClientFromSession(t3n, getNodeUrl());
  const { agents } = await orgData.listAgents({ orgDid });
  console.log("Agents:", agents.map((a) => `${a.name} (${a.did})`));
}
