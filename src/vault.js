// Private vault for security reports.
//
// The triage agent never needs raw reporter PII or exploit detail to do its
// job, so intake seals those fields with AES-256-GCM under a vault key.
// What circulates to the team is a redacted summary. Opening a sealed report
// requires an explicit role grant, and every open/deny lands in a
// SHA-256 hash-chained audit log that can be verified offline.
//
// In production the sealed blob + audit head are anchored in Terminal 3
// tenant KV maps (see src/terminal3.js) so access is governed by did:t3n
// delegation grants instead of a shared app secret.

import { createCipheriv, createDecipheriv, createHash, randomBytes, timingSafeEqual } from "node:crypto";

const sha256 = (s) => createHash("sha256").update(s).digest("hex");

export class AuditLog {
  constructor() {
    this.entries = [];
    this.head = "0".repeat(64);
  }
  append(event) {
    const entry = { seq: this.entries.length, at: new Date().toISOString(), prev: this.head, ...event };
    entry.hash = sha256(JSON.stringify({ ...entry, hash: undefined }));
    this.head = entry.hash;
    this.entries.push(entry);
    return entry;
  }
  verify() {
    let prev = "0".repeat(64);
    for (const e of this.entries) {
      if (e.prev !== prev) return false;
      if (sha256(JSON.stringify({ ...e, hash: undefined })) !== e.hash) return false;
      prev = e.hash;
    }
    return prev === this.head;
  }
}

export class Vault {
  /** @param {Buffer} key 32-byte vault key (from T3N secrets map in prod) */
  constructor(key) {
    if (!Buffer.isBuffer(key) || key.length !== 32) throw new Error("vault key must be 32 bytes");
    this.key = key;
    this.reports = new Map(); // id -> { summary, sealed }
    this.audit = new AuditLog();
  }

  seal(report) {
    const id = `SEC-${randomBytes(4).toString("hex").toUpperCase()}`;
    const iv = randomBytes(12);
    const cipher = createCipheriv("aes-256-gcm", this.key, iv);
    const plaintext = JSON.stringify({
      reporter: report.reporter, // { name, email, did? } — PII, sealed
      detail: report.detail, // exploit detail — sealed
    });
    const ciphertext = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
    const sealed = {
      iv: iv.toString("base64"),
      tag: cipher.getAuthTag().toString("base64"),
      ciphertext: ciphertext.toString("base64"),
      commitment: sha256(plaintext), // lets anyone verify a later reveal
    };
    const summary = {
      id,
      title: report.title,
      component: report.component ?? "unknown",
      receivedAt: new Date().toISOString(),
      reporterDid: report.reporter?.did ?? null, // DID is safe to show; name/email are not
      commitment: sealed.commitment,
    };
    this.reports.set(id, { summary, sealed });
    this.audit.append({ type: "seal", reportId: id, actor: "intake-agent" });
    return summary;
  }

  /**
   * Open a sealed report. `grant` is the caller's delegation:
   * { did, roles: ["security-lead"|"responder"|"auditor"], reportIds?: string[] }
   * Auditors may read the audit log but never the sealed payload.
   */
  open(id, grant, purpose) {
    const rec = this.reports.get(id);
    const allowed =
      rec &&
      grant?.did &&
      (grant.roles?.includes("security-lead") ||
        (grant.roles?.includes("responder") && (grant.reportIds ?? []).includes(id)));
    if (!allowed) {
      this.audit.append({ type: "open-denied", reportId: id, actor: grant?.did ?? "anonymous", purpose });
      throw new Error(`access denied for ${grant?.did ?? "anonymous"} on ${id}`);
    }
    const decipher = createDecipheriv("aes-256-gcm", this.key, Buffer.from(rec.sealed.iv, "base64"));
    decipher.setAuthTag(Buffer.from(rec.sealed.tag, "base64"));
    const plaintext = Buffer.concat([
      decipher.update(Buffer.from(rec.sealed.ciphertext, "base64")),
      decipher.final(),
    ]).toString("utf8");
    const ok = timingSafeEqual(Buffer.from(sha256(plaintext)), Buffer.from(rec.sealed.commitment));
    if (!ok) throw new Error("commitment mismatch — sealed payload was tampered with");
    this.audit.append({ type: "open", reportId: id, actor: grant.did, purpose });
    return JSON.parse(plaintext);
  }
}
