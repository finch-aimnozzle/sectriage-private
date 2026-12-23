// Deterministic severity triage for incoming security reports.
// Transparent scoring: every point carries a human-readable reason.

const SIGNALS = [
  { re: /\b(rce|remote code execution|command injection|code execution)\b/i, points: 40, reason: "code execution impact" },
  { re: /\b(auth(entication)? bypass|privilege escalation|account takeover)\b/i, points: 35, reason: "authentication/privilege impact" },
  { re: /\b(sql injection|sqli|database dump)\b/i, points: 30, reason: "database compromise" },
  { re: /\b(unauthenticated|no auth|without login|pre-auth)\b/i, points: 20, reason: "reachable without authentication" },
  { re: /\b(pii|personal data|passwords?|credentials?|tokens?|private keys?)\b/i, points: 15, reason: "sensitive data exposure" },
  { re: /\b(xss|cross-site scripting|csrf|ssrf)\b/i, points: 15, reason: "web injection / request forgery" },
  { re: /\b(production|prod\b|live users?|all users)\b/i, points: 10, reason: "production / broad user impact" },
  { re: /\b(proof of concept|poc|reproduc\w+|steps to reproduce)\b/i, points: 5, reason: "reproduction provided" },
  { re: /\b(theoretical|maybe|might|unconfirmed)\b/i, points: -10, reason: "unconfirmed / theoretical" },
];

export function classify(report) {
  const text = `${report.title ?? ""}\n${report.detail ?? ""}`;
  let score = 0;
  const reasons = [];
  for (const s of SIGNALS) {
    if (s.re.test(text)) {
      score += s.points;
      reasons.push(`${s.points > 0 ? "+" : ""}${s.points} ${s.reason}`);
    }
  }
  score = Math.max(0, Math.min(100, score));
  const severity =
    score >= 65 ? "critical" : score >= 45 ? "high" : score >= 25 ? "medium" : score >= 10 ? "low" : "informational";
  const slaHours = { critical: 4, high: 24, medium: 72, low: 168, informational: 336 }[severity];
  return { score, severity, slaHours, reasons };
}

const OWNERS = [
  { re: /\b(auth|login|session|password|oauth|sso)\b/i, owner: "identity-team" },
  { re: /\b(payment|billing|invoice|checkout)\b/i, owner: "payments-team" },
  { re: /\b(api|endpoint|graphql|rest)\b/i, owner: "platform-team" },
  { re: /\b(mobile|android|ios|app)\b/i, owner: "mobile-team" },
];

export function suggestOwner(report) {
  const comp = report.component ?? "";
  for (const o of OWNERS) if (o.re.test(comp)) return o.owner;
  const text = `${report.title ?? ""} ${report.detail ?? ""}`;
  for (const o of OWNERS) if (o.re.test(text)) return o.owner;
  return "security-triage";
}
