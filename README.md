# SecTriage Private

**A security-report triage agent that never holds raw reporter PII or exploit detail.**
Built for the Terminal 3 Build+Scale Agent Micro Grant (DoraHacks), adapting
SecTriage — our Jira security-triage agent submitted to Atlassian Codegeist
2026 — to the Terminal 3 Agent Developer Kit trust model.

## The problem

Security inboxes are some of the most sensitive data a company holds: who
reported a vulnerability, how to exploit it, and who has looked at it since.
Today that data sits in tickets and inboxes readable by anyone with tracker
access, and AI triage agents make it worse by ingesting the raw text into
prompts and logs.

## How it works

1. **Intake + triage without PII.** The agent classifies severity with a
   transparent, deterministic scorer (every point carries a reason), routes
   to an owning team, and sets an SLA — none of which needs the reporter's
   identity. (`src/triage.js`)
2. **Seal.** Reporter name/email and exploit detail are sealed with
   AES-256-GCM. The team circulates only a redacted summary: title,
   component, severity, the reporter's `did:t3n` (safe to show), and a
   SHA-256 commitment anyone can verify against a later reveal.
   (`src/vault.js`)
3. **Governed opening.** Opening a sealed report requires a role grant
   (security-lead, or a responder scoped to that report). Auditors can read
   the audit log but never the payload. Every seal / open / denied-open
   lands in a hash-chained audit log that verifies offline and breaks if
   any entry is edited.
4. **Terminal 3 trust layer.** In production the commitments and audit head
   anchor into Terminal 3 tenant KV maps (deny-by-default ACLs), responders
   receive a `did:t3n` member-delegation grant for exactly one read-only
   function (`check`) with no egress hosts, and the node's own audit events
   cross-check the local chain. The agent asks yes/no questions inside the
   TEE; it never receives raw private data. (`src/terminal3.js`, using
   `@terminal3/t3n-sdk`: `T3nClient`, `resolveTrustAnchor`, `handshake`,
   `authenticate`, `tenant.maps`, `fanOutGrant`/`updateMemberDelegation`,
   `getAuditEvents`.)

## Run it

```bash
npm test     # 6 tests: triage, PII non-leakage, grant policy, audit chain
npm run demo # intake -> triage -> seal -> denied open -> audited open -> chain verify
```

Live Terminal 3 sandbox check (free developer key from terminal3.io;
sandbox credits are covered during the program):

```bash
T3N_API_KEY=0x... npm run t3:whoami   # prints your authenticated did:t3n
```

**Honest status:** the local vault, triage, grant policy, and audit chain
are complete and tested. The SDK adapter is written against the official
`@terminal3/t3n-sdk` 5.49 API, but a live sandbox authentication from our
build environment currently fails at the network layer (TLS socket closed
by the egress proxy before the trust-manifest fetch completes), so we do
not claim a live `did:t3n` provisioning yet. That is the first milestone
the micro-grant would fund.

## Adoption — stated plainly

SecTriage (the parent product) was submitted to Atlassian Codegeist 2026
this week; it has **no external users yet**, and this private variant has
none either. We are not dressing that up. The grant's build+scale shape is
exactly the gap: finish live T3N provisioning, put the sealed-intake flow
in front of small security teams and bug-bounty reporters, and publish
usage analytics (reports sealed, median time-to-triage, audit opens) as
the adoption evidence. Public visibility so far: the Codegeist submission
and demo video, plus this repository and demo.

## Layout

- `src/triage.js` — severity scorer + owner routing
- `src/vault.js` — AES-256-GCM sealing, grant-checked opening, hash-chained audit
- `src/terminal3.js` — Terminal 3 ADK adapter (auth, KV anchoring, delegation, node audit)
- `src/t3-whoami.js` — live sandbox identity check
- `demo.js` — end-to-end walkthrough
- `test/sectriage.test.js` — 6 tests, no network
