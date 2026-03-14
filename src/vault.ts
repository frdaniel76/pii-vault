/**
 * SecretVault — AES-256-GCM encrypted in-memory secret store.
 *
 * Adapted from SmartRouter's secret-vault.ts with:
 * - Names detection removed (too noisy)
 * - Auto-destroy timer removed (VaultStore owns lifecycle)
 * - AnthropicMessage dependency removed (operates on plain strings)
 * - TTL enforcement delegated to VaultStore
 */

import crypto from "node:crypto";
import {
  fresh,
  EMAIL,
  CREDIT_CARD,
  PHONE,
  IP_ADDRESS,
  UK_NINO,
  UK_POSTCODE,
  PEM_BLOCK,
  PEM_HEADER,
} from "./patterns.js";

// ── Placeholder ───────────────────────────────────────────────────────────────

export const VAULT_PLACEHOLDER_PATTERN = "<<([a-z]{2,8}):([0-9a-f]{12})>>";

function freshPlaceholderRe(): RegExp {
  return /<<([a-z]{2,8}):([0-9a-f]{12})>>/g;
}

// ── Helpers ───────────────────────────────────────────────────────────────────

function isPrivateIp(ip: string): boolean {
  const parts = ip.split(".").map(Number);
  if (parts.length !== 4 || parts.some((p) => isNaN(p) || p < 0 || p > 255)) return false;
  const [a, b] = [parts[0]!, parts[1]!];
  return (
    a === 10 ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    a === 127 ||
    (a === 169 && b === 254) ||
    (a === 100 && b >= 64 && b <= 127)
  );
}

function shannonEntropy(s: string): number {
  const freq = new Map<string, number>();
  for (const c of s) freq.set(c, (freq.get(c) ?? 0) + 1);
  let h = 0;
  for (const count of freq.values()) {
    const p = count / s.length;
    h -= p * Math.log2(p);
  }
  return h;
}

function findCodeBlockRanges(text: string): Array<[number, number]> {
  const ranges: Array<[number, number]> = [];
  const fenceMatches = [...text.matchAll(/```/g)];
  for (let i = 0; i + 1 < fenceMatches.length; i += 2) {
    const start = fenceMatches[i]!.index!;
    const end = fenceMatches[i + 1]!.index! + 3;
    ranges.push([start, end]);
  }
  // Unclosed fence: treat rest of text as code
  if (fenceMatches.length % 2 !== 0) {
    ranges.push([fenceMatches[fenceMatches.length - 1]!.index!, text.length]);
  }
  return ranges;
}

function inCodeBlock(index: number, ranges: Array<[number, number]>): boolean {
  return ranges.some(([s, e]) => index >= s && index < e);
}

// ── Match collection ──────────────────────────────────────────────────────────

interface MatchOp {
  start: number;
  end: number;
  value: string;
  type: string;
  pass: number;
}

function collectMatches(text: string, codeRanges: Array<[number, number]>): MatchOp[] {
  const ops: MatchOp[] = [];

  // Pass 1: API keys, bearer tokens, PEM, credentials — always vault, even in code
  const API_KEY_RE =
    /\b(sk-ant-[A-Za-z0-9_-]{20,}|sk-[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}|xoxb-[A-Za-z0-9-]{20,}|xoxp-[A-Za-z0-9-]{20,}|AIza[A-Za-z0-9_-]{35}|AKIA[A-Z0-9]{16}|ey[A-Za-z0-9_-]{10,}\.ey[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})/g;
  for (const m of text.matchAll(API_KEY_RE)) {
    ops.push({ start: m.index!, end: m.index! + m[0].length, value: m[0], type: "key", pass: 1 });
  }

  const BEARER_RE = /Bearer\s+[A-Za-z0-9._~+/=-]{8,}/g;
  for (const m of text.matchAll(BEARER_RE)) {
    ops.push({ start: m.index!, end: m.index! + m[0].length, value: m[0], type: "token", pass: 1 });
  }

  for (const m of text.matchAll(fresh(PEM_BLOCK))) {
    ops.push({ start: m.index!, end: m.index! + m[0].length, value: m[0], type: "cert", pass: 1 });
  }

  for (const m of text.matchAll(fresh(PEM_HEADER))) {
    ops.push({ start: m.index!, end: m.index! + m[0].length, value: m[0], type: "cert", pass: 1 });
  }

  const CRED_RE = /(password|passwd|secret|token|api[_\s]?key|apikey)\s*[:=]\s*(\S{4,})/gi;
  for (const m of text.matchAll(CRED_RE)) {
    ops.push({ start: m.index!, end: m.index! + m[0].length, value: m[0], type: "pass", pass: 1 });
  }

  // Pass 2: Connection strings — skip code blocks
  const CONN_RE =
    /(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqps?|ftps?|sftp):\/\/[^\s"'>]{8,}/gi;
  for (const m of text.matchAll(CONN_RE)) {
    if (!inCodeBlock(m.index!, codeRanges)) {
      ops.push({ start: m.index!, end: m.index! + m[0].length, value: m[0], type: "conn", pass: 2 });
    }
  }

  // Pass 3: High-sensitivity PII — skip code blocks
  for (const m of text.matchAll(fresh(EMAIL))) {
    if (!inCodeBlock(m.index!, codeRanges)) {
      ops.push({ start: m.index!, end: m.index! + m[0].length, value: m[0], type: "email", pass: 3 });
    }
  }

  for (const m of text.matchAll(fresh(CREDIT_CARD))) {
    if (!inCodeBlock(m.index!, codeRanges)) {
      ops.push({ start: m.index!, end: m.index! + m[0].length, value: m[0], type: "cc", pass: 3 });
    }
  }

  for (const m of text.matchAll(fresh(UK_NINO))) {
    if (!inCodeBlock(m.index!, codeRanges)) {
      ops.push({ start: m.index!, end: m.index! + m[0].length, value: m[0], type: "nino", pass: 3 });
    }
  }

  // Pass 4: Context-checked PII — skip code blocks
  for (const m of text.matchAll(fresh(PHONE))) {
    if (!inCodeBlock(m.index!, codeRanges)) {
      ops.push({ start: m.index!, end: m.index! + m[0].length, value: m[0], type: "phone", pass: 4 });
    }
  }

  for (const m of text.matchAll(fresh(IP_ADDRESS))) {
    if (!inCodeBlock(m.index!, codeRanges) && isPrivateIp(m[0])) {
      ops.push({ start: m.index!, end: m.index! + m[0].length, value: m[0], type: "ip", pass: 4 });
    }
  }

  for (const m of text.matchAll(fresh(UK_POSTCODE))) {
    if (!inCodeBlock(m.index!, codeRanges)) {
      ops.push({ start: m.index!, end: m.index! + m[0].length, value: m[0], type: "post", pass: 4 });
    }
  }

  const FPATH_RE =
    /(?:\/home\/|\/Users\/|C:\\Users\\)[A-Za-z0-9_.-]+(?:\/[A-Za-z0-9_./\\-]*)*/g;
  for (const m of text.matchAll(FPATH_RE)) {
    if (!inCodeBlock(m.index!, codeRanges)) {
      ops.push({ start: m.index!, end: m.index! + m[0].length, value: m[0], type: "path", pass: 4 });
    }
  }

  // Pass 5: High-entropy strings — skip code blocks
  const ENTROPY_RE = /[A-Za-z0-9+/]{32,}/g;
  for (const m of text.matchAll(ENTROPY_RE)) {
    if (!inCodeBlock(m.index!, codeRanges) && shannonEntropy(m[0]) > 4.0) {
      ops.push({ start: m.index!, end: m.index! + m[0].length, value: m[0], type: "secret", pass: 5 });
    }
  }

  return ops;
}

/** Remove overlapping matches — lower pass wins; on tie prefer longer match. */
function deoverlap(ops: MatchOp[]): MatchOp[] {
  const sorted = [...ops].sort((a, b) => {
    if (a.pass !== b.pass) return a.pass - b.pass;
    if (a.start !== b.start) return a.start - b.start;
    return (b.end - b.start) - (a.end - a.start); // longer match wins on tie
  });
  const occupied: Array<[number, number]> = [];
  const result: MatchOp[] = [];
  for (const op of sorted) {
    const overlaps = occupied.some(([s, e]) => op.start < e && op.end > s);
    if (!overlaps) {
      result.push(op);
      occupied.push([op.start, op.end]);
    }
  }
  return result.sort((a, b) => a.start - b.start);
}

// ── Vault ─────────────────────────────────────────────────────────────────────

export interface RedactResult {
  redacted: string;
  count: number;
  categories: string[];
}

export interface RehydrateResult {
  text: string;
  restored: number;
  warnings: string[];
}

interface EncryptedEntry {
  ciphertext: Buffer;
  iv: Buffer;
  authTag: Buffer;
  type: string;
}

export class SecretVault {
  private readonly rootKey: Buffer;
  private readonly valueToId = new Map<string, string>(); // HMAC(value) → placeholderId
  private readonly idToEntry = new Map<string, EncryptedEntry>();
  private isDestroyed = false;

  constructor() {
    this.rootKey = crypto.randomBytes(32);
  }

  private hmacKey(value: string): string {
    return crypto.createHmac("sha256", this.rootKey).update(value, "utf8").digest("hex");
  }

  private encrypt(value: string, type: string): EncryptedEntry {
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv("aes-256-gcm", this.rootKey, iv);
    const ciphertext = Buffer.concat([cipher.update(value, "utf8"), cipher.final()]);
    const authTag = cipher.getAuthTag();
    return { ciphertext, iv, authTag, type };
  }

  private decrypt(entry: EncryptedEntry): string | null {
    try {
      const decipher = crypto.createDecipheriv("aes-256-gcm", this.rootKey, entry.iv);
      decipher.setAuthTag(entry.authTag);
      const buf = Buffer.concat([decipher.update(entry.ciphertext), decipher.final()]);
      const plain = buf.toString("utf8");
      buf.fill(0);
      return plain;
    } catch {
      return null;
    }
  }

  private getOrCreatePlaceholder(value: string, type: string): string {
    if (this.isDestroyed) throw new Error("SecretVault: use after destroy");
    const hmac = this.hmacKey(value);
    const existingId = this.valueToId.get(hmac);
    if (existingId !== undefined) return `<<${type}:${existingId}>>`;
    let id: string;
    do {
      id = crypto.randomBytes(6).toString("hex");
    } while (this.idToEntry.has(id));
    this.valueToId.set(hmac, id);
    this.idToEntry.set(id, this.encrypt(value, type));
    return `<<${type}:${id}>>`;
  }

  redact(text: string): RedactResult {
    if (this.isDestroyed) throw new Error("SecretVault: use after destroy");
    const codeRanges = findCodeBlockRanges(text);
    const ops = deoverlap(collectMatches(text, codeRanges));

    let redacted = text;
    for (let i = ops.length - 1; i >= 0; i--) {
      const op = ops[i]!;
      const placeholder = this.getOrCreatePlaceholder(op.value, op.type);
      redacted = redacted.slice(0, op.start) + placeholder + redacted.slice(op.end);
    }

    return {
      redacted,
      count: ops.length,
      categories: [...new Set(ops.map((op) => op.type))],
    };
  }

  rehydrate(text: string): RehydrateResult {
    if (this.isDestroyed) {
      return { text, restored: 0, warnings: ["session has been destroyed"] };
    }
    const warnings: string[] = [];
    let restored = 0;
    const result = text.replace(freshPlaceholderRe(), (full, _type: string, id: string) => {
      const entry = this.idToEntry.get(id);
      if (!entry) {
        warnings.push(`unknown placeholder ${full}`);
        return full;
      }
      const plain = this.decrypt(entry);
      if (plain === null) {
        warnings.push(`decryption failed for ${full}`);
        return full;
      }
      restored++;
      return plain;
    });
    return { text: result, restored, warnings };
  }

  destroy(): void {
    if (this.isDestroyed) return;
    this.rootKey.fill(0);
    this.idToEntry.clear();
    this.valueToId.clear();
    this.isDestroyed = true;
  }

  get destroyed(): boolean {
    return this.isDestroyed;
  }

  get size(): number {
    return this.idToEntry.size;
  }

  toJSON(): string {
    return "[SecretVault — contents redacted]";
  }
}
