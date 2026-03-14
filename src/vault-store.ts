/**
 * VaultStore — singleton session manager for SecretVault instances.
 * Owns the lifecycle of all vaults: creation, TTL refresh, sweep, destroy.
 */

import crypto from "node:crypto";
import { SecretVault } from "./vault.js";

const TTL_MS = 30 * 60 * 1000; // 30 minutes sliding
const SWEEP_INTERVAL_MS = 5 * 60 * 1000; // sweep every 5 minutes

interface Entry {
  vault: SecretVault;
  lastAccessAt: number;
}

export class VaultStore {
  private readonly sessions = new Map<string, Entry>();
  private readonly sweepTimer: ReturnType<typeof setInterval>;

  constructor() {
    this.sweepTimer = setInterval(() => this.sweep(), SWEEP_INTERVAL_MS);
    // Allow process to exit naturally even if sweep timer is pending
    if (typeof this.sweepTimer === "object" && this.sweepTimer !== null) {
      (this.sweepTimer as NodeJS.Timeout).unref?.();
    }
  }

  /** Get vault for a session, refreshing TTL. Returns null if expired or not found. */
  get(sessionId: string): SecretVault | null {
    const entry = this.sessions.get(sessionId);
    if (!entry) return null;
    if (Date.now() - entry.lastAccessAt > TTL_MS) {
      entry.vault.destroy();
      this.sessions.delete(sessionId);
      return null;
    }
    entry.lastAccessAt = Date.now();
    return entry.vault;
  }

  /** Get existing vault or create a fresh one. */
  getOrCreate(sessionId: string): SecretVault {
    const existing = this.get(sessionId);
    if (existing) return existing;
    const vault = new SecretVault();
    this.sessions.set(sessionId, { vault, lastAccessAt: Date.now() });
    return vault;
  }

  /** Explicitly destroy a session and zero its vault key. */
  destroy(sessionId: string): boolean {
    const entry = this.sessions.get(sessionId);
    if (!entry) return false;
    entry.vault.destroy();
    this.sessions.delete(sessionId);
    return true;
  }

  /** Generate a cryptographically random session ID. */
  generateId(): string {
    return crypto.randomBytes(8).toString("hex");
  }

  /** Number of active sessions. */
  get activeCount(): number {
    return this.sessions.size;
  }

  /** Destroy all expired sessions. Called automatically every 5 minutes. */
  sweep(): void {
    const now = Date.now();
    for (const [id, entry] of this.sessions) {
      if (now - entry.lastAccessAt > TTL_MS) {
        entry.vault.destroy();
        this.sessions.delete(id);
      }
    }
  }

  /** Destroy all sessions and stop sweep timer. */
  shutdown(): void {
    clearInterval(this.sweepTimer);
    for (const [, entry] of this.sessions) {
      entry.vault.destroy();
    }
    this.sessions.clear();
  }
}

export const vaultStore = new VaultStore();
