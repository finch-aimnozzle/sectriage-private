import { test } from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { classify, suggestOwner } from "../src/triage.js";
import { Vault } from "../src/vault.js";

const report = {
  title: "Unauthenticated RCE in export endpoint",
  component: "api",
  reporter: { name: "A. Researcher", email: "r@example.com", did: "did:t3n:reporter" },
  detail: "pre-auth command injection, proof of concept included, production",
};

test("critical unauthenticated RCE classifies critical with reasons", () => {
  const t = classify(report);
  assert.equal(t.severity, "critical");
  assert.ok(t.reasons.length >= 3);
  assert.equal(t.slaHours, 4);
});

test("theoretical low-impact report stays low", () => {
  const t = classify({ title: "Maybe XSS somewhere", detail: "theoretical, unconfirmed" });
  assert.ok(["low", "informational", "medium"].includes(t.severity));
  assert.ok(t.score < 45);
});

test("owner routing by component keywords", () => {
  assert.equal(suggestOwner({ title: "login session fixation" }), "identity-team");
  assert.equal(suggestOwner({ title: "invoice total tampering", component: "billing" }), "payments-team");
  assert.equal(suggestOwner({ title: "something odd" }), "security-triage");
});

test("summary never leaks reporter PII or exploit detail", () => {
  const v = new Vault(randomBytes(32));
  const s = v.seal(report);
  const text = JSON.stringify(s);
  assert.ok(!text.includes("Researcher"));
  assert.ok(!text.includes("r@example.com"));
  assert.ok(!text.includes("command injection"));
  assert.equal(s.reporterDid, "did:t3n:reporter");
});

test("security lead can open; auditor and unscoped responder cannot", () => {
  const v = new Vault(randomBytes(32));
  const s = v.seal(report);
  assert.throws(() => v.open(s.id, { did: "did:t3n:a", roles: ["auditor"] }, "peek"), /denied/);
  assert.throws(() => v.open(s.id, { did: "did:t3n:b", roles: ["responder"], reportIds: [] }, "fix"), /denied/);
  const scoped = v.open(s.id, { did: "did:t3n:c", roles: ["responder"], reportIds: [s.id] }, "fix");
  assert.equal(scoped.reporter.email, "r@example.com");
  const lead = v.open(s.id, { did: "did:t3n:d", roles: ["security-lead"] }, "verify");
  assert.match(lead.detail, /command injection/);
});

test("audit chain records seal/deny/open and verifies; tampering breaks it", () => {
  const v = new Vault(randomBytes(32));
  const s = v.seal(report);
  assert.throws(() => v.open(s.id, { did: "did:t3n:x", roles: [] }, "peek"));
  v.open(s.id, { did: "did:t3n:lead", roles: ["security-lead"] }, "verify");
  assert.deepEqual(v.audit.entries.map((e) => e.type), ["seal", "open-denied", "open"]);
  assert.equal(v.audit.verify(), true);
  v.audit.entries[1].actor = "did:t3n:someone-else";
  assert.equal(v.audit.verify(), false);
});
