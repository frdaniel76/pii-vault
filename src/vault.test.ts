import { describe, it, expect, beforeEach } from "vitest";
import { SecretVault } from "./vault.js";

describe("SecretVault — redact", () => {
  let vault: SecretVault;

  beforeEach(() => {
    vault = new SecretVault();
  });

  it("replaces email with placeholder", () => {
    const { redacted, count, categories } = vault.redact("send to alice@example.com please");
    expect(redacted).not.toContain("alice@example.com");
    expect(redacted).toMatch(/<<email:[0-9a-f]{12}>>/);
    expect(count).toBe(1);
    expect(categories).toContain("email");
  });

  it("replaces API key with placeholder", () => {
    const key = "sk-ant-api03-" + "a".repeat(30);
    const { redacted } = vault.redact(`my key: ${key}`);
    expect(redacted).not.toContain(key);
    expect(redacted).toMatch(/<<key:[0-9a-f]{12}>>/);
  });

  it("replaces private IP with placeholder", () => {
    const { redacted } = vault.redact("server at 192.168.1.50");
    expect(redacted).not.toContain("192.168.1.50");
    expect(redacted).toMatch(/<<ip:[0-9a-f]{12}>>/);
  });

  it("replaces UK postcode", () => {
    const { redacted } = vault.redact("deliver to SW1A 2AA");
    expect(redacted).not.toContain("SW1A 2AA");
  });

  it("replaces file path", () => {
    const { redacted } = vault.redact("config: /home/alice/.config");
    expect(redacted).not.toContain("/home/alice");
    expect(redacted).toMatch(/<<path:[0-9a-f]{12}>>/);
  });

  it("replaces credential assignment", () => {
    const { redacted } = vault.redact("password=hunter2");
    expect(redacted).not.toContain("hunter2");
  });

  it("replaces multiple PII items", () => {
    const { redacted, count } = vault.redact(
      "email: bob@test.com, server: 10.0.0.1",
    );
    expect(redacted).not.toContain("bob@test.com");
    expect(redacted).not.toContain("10.0.0.1");
    expect(count).toBeGreaterThanOrEqual(2);
  });

  it("leaves non-PII text unchanged", () => {
    const text = "The weather in London is 15 degrees.";
    const { redacted, count } = vault.redact(text);
    expect(redacted).toBe(text);
    expect(count).toBe(0);
  });

  it("does not redact inside code blocks", () => {
    const text = "```\nalice@example.com\n```";
    const { redacted } = vault.redact(text);
    expect(redacted).toContain("alice@example.com");
  });

  it("still redacts API keys inside code blocks (pass 1)", () => {
    const key = "sk-ant-api03-" + "b".repeat(30);
    const text = "```\n" + key + "\n```";
    const { redacted } = vault.redact(text);
    expect(redacted).not.toContain(key);
  });

  it("deduplicates — same value produces same placeholder", () => {
    const { redacted: r1 } = vault.redact("alice@example.com");
    const { redacted: r2 } = vault.redact("contact alice@example.com again");
    const ph1 = r1.match(/<<email:[0-9a-f]{12}>>/)?.[0];
    const ph2 = r2.match(/<<email:[0-9a-f]{12}>>/)?.[0];
    expect(ph1).toBeDefined();
    expect(ph1).toBe(ph2);
  });

  it("vault.size reflects unique secrets stored", () => {
    vault.redact("alice@example.com and bob@example.com");
    expect(vault.size).toBe(2);
  });

  it("same value across two redact calls counts once in vault", () => {
    vault.redact("alice@example.com");
    vault.redact("alice@example.com");
    expect(vault.size).toBe(1);
  });

  it("does not redact public IPs", () => {
    const text = "DNS at 8.8.8.8";
    const { redacted } = vault.redact(text);
    expect(redacted).toBe(text);
  });
});

describe("SecretVault — rehydrate", () => {
  let vault: SecretVault;

  beforeEach(() => {
    vault = new SecretVault();
  });

  it("restores a single email", () => {
    const { redacted } = vault.redact("reach me at alice@example.com");
    const { text, restored } = vault.rehydrate(redacted);
    expect(text).toBe("reach me at alice@example.com");
    expect(restored).toBe(1);
  });

  it("restores multiple placeholders", () => {
    const original = "email bob@test.com, server 10.0.0.5";
    const { redacted } = vault.redact(original);
    const { text, restored } = vault.rehydrate(redacted);
    expect(text).toBe(original);
    expect(restored).toBeGreaterThanOrEqual(2);
  });

  it("returns empty warnings on clean rehydrate", () => {
    const { redacted } = vault.redact("alice@example.com");
    const { warnings } = vault.rehydrate(redacted);
    expect(warnings).toHaveLength(0);
  });

  it("warns on unknown placeholder", () => {
    const { warnings, text } = vault.rehydrate("hello <<email:000000000000>> world");
    expect(warnings.length).toBeGreaterThan(0);
    expect(text).toContain("<<email:000000000000>>");
  });

  it("leaves text unchanged when no placeholders present", () => {
    const { text, restored } = vault.rehydrate("no placeholders here");
    expect(text).toBe("no placeholders here");
    expect(restored).toBe(0);
  });

  it("round-trips complex text", () => {
    const original =
      "Hi, I'm alice@example.com. My server is at 192.168.0.10. " +
      "password=sup3rsecret. Please respond.";
    const { redacted } = vault.redact(original);
    const { text } = vault.rehydrate(redacted);
    expect(text).toBe(original);
  });
});

describe("SecretVault — destroy", () => {
  it("destroy prevents further redact calls", () => {
    const vault = new SecretVault();
    vault.destroy();
    expect(() => vault.redact("alice@example.com")).toThrow("use after destroy");
  });

  it("rehydrate after destroy returns text with warning", () => {
    const vault = new SecretVault();
    const { redacted } = vault.redact("alice@example.com");
    vault.destroy();
    const { text, warnings } = vault.rehydrate(redacted);
    expect(warnings.length).toBeGreaterThan(0);
    expect(warnings[0]).toContain("destroyed");
    // placeholder stays in text (cannot decrypt after destroy)
    expect(text).toContain("<<email:");
  });

  it("destroyed flag is set", () => {
    const vault = new SecretVault();
    expect(vault.destroyed).toBe(false);
    vault.destroy();
    expect(vault.destroyed).toBe(true);
  });

  it("double-destroy is safe", () => {
    const vault = new SecretVault();
    vault.destroy();
    expect(() => vault.destroy()).not.toThrow();
  });

  it("toJSON does not leak vault contents", () => {
    const vault = new SecretVault();
    vault.redact("alice@example.com");
    const json = JSON.stringify({ vault });
    expect(json).toContain("redacted");
    expect(json).not.toContain("alice");
  });
});
