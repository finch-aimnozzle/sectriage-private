// End-to-end demo: intake -> triage -> seal -> redacted summary ->
// authorized open (audited) -> unauthorized open (denied + audited).
import { randomBytes } from "node:crypto";
import { classify, suggestOwner } from "./src/triage.js";
import { Vault } from "./src/vault.js";

const vault = new Vault(randomBytes(32)); // prod: key from T3N secrets map

const report = {
  title: "Unauthenticated RCE in report-export endpoint",
  component: "api",
  reporter: { name: "A. Researcher", email: "researcher@example.com", did: "did:t3n:reporter-demo" },
  detail: "POST /api/export with crafted template executes shell commands pre-auth. PoC attached in original mail.",
};

console.log("== 1. Intake ==");
console.log(`report: ${report.title}`);

const triage = classify(report);
console.log("\n== 2. Agent triage (no PII needed) ==");
console.log(`severity=${triage.severity} score=${triage.score} sla=${triage.slaHours}h owner=${suggestOwner(report)}`);
for (const r of triage.reasons) console.log(`  ${r}`);

const summary = vault.seal(report);
console.log("\n== 3. Sealed into vault; team sees only the redacted summary ==");
console.log(JSON.stringify({ ...summary, severity: triage.severity }, null, 2));
console.log("reporter name/email and exploit detail: NOT in summary, AES-256-GCM sealed");

console.log("\n== 4. Unauthorized open attempt ==");
try {
  vault.open(summary.id, { did: "did:t3n:curious-intern", roles: ["auditor"] }, "just looking");
} catch (e) {
  console.log(`denied: ${e.message}`);
}

console.log("\n== 5. Security lead opens with purpose (audited) ==");
const opened = vault.open(summary.id, { did: "did:t3n:security-lead", roles: ["security-lead"] }, "verify PoC, page api owner");
console.log(`reporter: ${opened.reporter.name} <${opened.reporter.email}>`);
console.log(`detail: ${opened.detail}`);

console.log("\n== 6. Audit chain ==");
for (const e of vault.audit.entries) console.log(`  #${e.seq} ${e.type} ${e.reportId} by ${e.actor}`);
console.log(`chain valid: ${vault.audit.verify()}  head: ${vault.audit.head.slice(0, 16)}...`);
console.log("\nIn production the commitment + audit head anchor into Terminal 3 tenant");
console.log("KV maps, and responders get a did:t3n delegation grant for `check` only");
console.log("(src/terminal3.js). The agent asks yes/no questions; it never holds raw PII.");
