// Terminal 3 (T3N) adapter — the production trust layer for SecTriage Private.
//
// Locally, src/vault.js seals reporter PII and keeps a hash-chained audit
// log. In production those two artifacts are anchored in Terminal 3 so that
// access is governed by did:t3n identities and member-delegation grants
// executed inside the TEE, not by an application secret:
//
//   1. The agent authenticates with its own ETH key -> did:t3n identity.
//   2. Sealed-report metadata (id, commitment, audit head — never plaintext)
//      is written to a tenant KV map with deny-by-default ACLs.
//   3. A responder is granted exactly one function (`check`) on the vault
//      contract via updateMemberDelegation/fanOutGrant, scoped to no egress
//      hosts. The agent can ask yes/no questions; it never receives raw PII.
//   4. getAuditEvents reads back the node's own audit trail to cross-check
//      the local hash chain.
//
// Requires a free Terminal 3 developer key (T3N_API_KEY, the ETH private key
// you registered with — claim at terminal3.io, sandbox credits are covered
// during the Build+Scale program). Without it, everything else in this repo
// still runs: the demo and tests use the local vault.

export async function connectT3(env = process.env) {
  const key = env.T3N_API_KEY;
  if (!key) throw new Error("T3N_API_KEY not set — claim a free sandbox key at terminal3.io");
  const sdk = await import("@terminal3/t3n-sdk");
  sdk.setEnvironment(env.T3N_ENV ?? "sandbox");
  const wasmComponent = await sdk.loadWasmComponent();
  const trustAnchor = await sdk.resolveTrustAnchor(env.T3N_ENV ?? "sandbox");
  const address = sdk.eth_get_address(key);
  const client = new sdk.T3nClient({
    wasmComponent,
    trustAnchor,
    EthSign: sdk.metamask_sign(address, undefined, key),
  });
  await client.handshake();
  const did = await client.authenticate(sdk.createEthAuthInput(address));
  return { sdk, client, did: did.value };
}

/** Anchor sealed-report metadata (commitments only) in a tenant KV map. */
export async function anchorReport(client, tenant, summary, auditHead) {
  await tenant.maps.create({
    tail: "sectriage-reports",
    visibility: "private",
    readers: [],
    writers: [],
  }).catch(() => {}); // already exists on re-runs
  await tenant.maps.entrySet("sectriage-reports", summary.id, JSON.stringify({
    commitment: summary.commitment,
    reporterDid: summary.reporterDid,
    receivedAt: summary.receivedAt,
    auditHead,
  }));
}

/** Grant a responder DID exactly one read-only vault function, no egress. */
export async function grantResponderCheck(sdk, client, { granteeDid, contractId }) {
  const grants = sdk.fanOutGrant(
    { grantee: granteeDid, contract_id: contractId, scopes: sdk.readOnlyScopes(["reports"]), allowed_hosts: [] },
    ["check"],
  );
  return client.updateMemberDelegation(grants);
}

export async function readNodeAudit(client, limit = 50) {
  return client.getAuditEvents({ limit });
}
