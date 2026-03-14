import { describe, it, expect, beforeEach, vi, afterEach } from "vitest";
import { VaultStore } from "./vault-store.js";

describe("VaultStore", () => {
  let store: VaultStore;

  beforeEach(() => {
    store = new VaultStore();
  });

  afterEach(() => {
    store.shutdown();
  });

  describe("getOrCreate", () => {
    it("creates a new vault for a new session", () => {
      const vault = store.getOrCreate("session-1");
      expect(vault).toBeDefined();
      expect(vault.destroyed).toBe(false);
    });

    it("returns the same vault for the same session", () => {
      const a = store.getOrCreate("session-1");
      const b = store.getOrCreate("session-1");
      expect(a).toBe(b);
    });

    it("returns different vaults for different sessions", () => {
      const a = store.getOrCreate("session-1");
      const b = store.getOrCreate("session-2");
      expect(a).not.toBe(b);
    });

    it("increments activeCount", () => {
      store.getOrCreate("s1");
      store.getOrCreate("s2");
      expect(store.activeCount).toBe(2);
    });
  });

  describe("get", () => {
    it("returns null for unknown session", () => {
      expect(store.get("unknown")).toBeNull();
    });

    it("returns vault for known session", () => {
      const vault = store.getOrCreate("s1");
      expect(store.get("s1")).toBe(vault);
    });

    it("secrets survive across get calls (same vault instance)", () => {
      const vault = store.getOrCreate("s1");
      const { redacted } = vault.redact("alice@example.com");
      const same = store.get("s1")!;
      const { text } = same.rehydrate(redacted);
      expect(text).toBe("alice@example.com");
    });
  });

  describe("destroy", () => {
    it("returns true for existing session", () => {
      store.getOrCreate("s1");
      expect(store.destroy("s1")).toBe(true);
    });

    it("returns false for unknown session", () => {
      expect(store.destroy("nope")).toBe(false);
    });

    it("vault is marked destroyed after session destroy", () => {
      const vault = store.getOrCreate("s1");
      store.destroy("s1");
      expect(vault.destroyed).toBe(true);
    });

    it("get returns null after destroy", () => {
      store.getOrCreate("s1");
      store.destroy("s1");
      expect(store.get("s1")).toBeNull();
    });

    it("decrements activeCount", () => {
      store.getOrCreate("s1");
      expect(store.activeCount).toBe(1);
      store.destroy("s1");
      expect(store.activeCount).toBe(0);
    });
  });

  describe("TTL expiry", () => {
    it("returns null for expired session on get", () => {
      vi.useFakeTimers();
      const store2 = new VaultStore();
      store2.getOrCreate("s1");
      // advance 31 minutes
      vi.advanceTimersByTime(31 * 60 * 1000);
      expect(store2.get("s1")).toBeNull();
      store2.shutdown();
      vi.useRealTimers();
    });

    it("refreshes TTL on each access", () => {
      vi.useFakeTimers();
      const store2 = new VaultStore();
      store2.getOrCreate("s1");
      // access at 20 min — should refresh TTL
      vi.advanceTimersByTime(20 * 60 * 1000);
      expect(store2.get("s1")).not.toBeNull(); // refreshes TTL
      // advance another 20 min (40 min total, but only 20 since last access)
      vi.advanceTimersByTime(20 * 60 * 1000);
      expect(store2.get("s1")).not.toBeNull();
      store2.shutdown();
      vi.useRealTimers();
    });

    it("sweep destroys expired sessions", () => {
      vi.useFakeTimers();
      const store2 = new VaultStore();
      const vault = store2.getOrCreate("s1");
      vi.advanceTimersByTime(31 * 60 * 1000);
      store2.sweep();
      expect(vault.destroyed).toBe(true);
      expect(store2.activeCount).toBe(0);
      store2.shutdown();
      vi.useRealTimers();
    });
  });

  describe("generateId", () => {
    it("generates a non-empty string", () => {
      expect(store.generateId().length).toBeGreaterThan(0);
    });

    it("generates unique IDs", () => {
      const ids = new Set(Array.from({ length: 100 }, () => store.generateId()));
      expect(ids.size).toBe(100);
    });
  });

  describe("shutdown", () => {
    it("destroys all active vaults", () => {
      const v1 = store.getOrCreate("s1");
      const v2 = store.getOrCreate("s2");
      store.shutdown();
      expect(v1.destroyed).toBe(true);
      expect(v2.destroyed).toBe(true);
      expect(store.activeCount).toBe(0);
    });
  });
});
