/**
 * Integration tests — Chinese model flow.
 *
 * Simulates the full 3-step pattern the bot uses when calling Chinese models:
 *   1. pii_scrub(user_message, session_id)
 *   2. [Chinese model call — mocked]
 *   3. pii_rehydrate(model_response, session_id)
 *
 * These tests are provider-agnostic: they verify the scrub/rehydrate
 * contract without making any real API calls.
 */

import { describe, it, expect, beforeEach } from "vitest";
import { VaultStore } from "./vault-store.js";
import { scan } from "./detector.js";

// ── Helpers ───────────────────────────────────────────────────────────────────

/** Simulate the bot calling pii_scrub — mirrors the MCP server handler */
function botScrub(store: VaultStore, text: string, sessionId: string) {
  const vault = store.getOrCreate(sessionId);
  const { redacted, count, categories } = vault.redact(text);
  return { scrubbed: redacted, session_id: sessionId, count, categories };
}

/** Simulate the bot calling pii_rehydrate */
function botRehydrate(store: VaultStore, text: string, sessionId: string) {
  const vault = store.get(sessionId);
  if (!vault) return { text, restored: 0, warnings: [`session '${sessionId}' not found or expired`] };
  return vault.rehydrate(text);
}

/** Simulate a Chinese model that echoes input back unchanged (worst case for placeholder leakage) */
function chineseModelEcho(input: string): string {
  return `I received: "${input}". Let me help with that.`;
}

/** Simulate a Chinese model that extracts and references the placeholder */
function chineseModelRefPlaceholder(input: string): string {
  const match = input.match(/<<\w+:[0-9a-f]{12}>>/);
  if (match) return `I'll contact ${match[0]} right away.`;
  return `Processed: ${input}`;
}

// ── Tests ─────────────────────────────────────────────────────────────────────

describe("Chinese model integration — single turn", () => {
  let store: VaultStore;
  const SESSION = "telegram-chat-12345";

  beforeEach(() => {
    store = new VaultStore();
  });

  it("scrubs email before model call, rehydrates after", () => {
    const userMessage = "Please email alice@example.com to confirm the booking";

    // Step 1: bot scrubs
    const { scrubbed, count } = botScrub(store, userMessage, SESSION);
    expect(scrubbed).not.toContain("alice@example.com");
    expect(scrubbed).toMatch(/<<email:[0-9a-f]{12}>>/);
    expect(count).toBe(1);

    // Step 2: model call (model never sees real email)
    const modelResponse = chineseModelEcho(scrubbed);
    expect(modelResponse).not.toContain("alice@example.com");

    // Step 3: bot rehydrates
    const { text, restored } = botRehydrate(store, modelResponse, SESSION);
    expect(text).toContain("alice@example.com");
    expect(restored).toBe(1);
  });

  it("scrubs phone number before model call", () => {
    const userMessage = "Call me on +44 7911 123456 after 6pm";
    const { scrubbed } = botScrub(store, userMessage, SESSION);
    expect(scrubbed).not.toContain("+44 7911 123456");
    const { text } = botRehydrate(store, chineseModelEcho(scrubbed), SESSION);
    expect(text).toContain("+44 7911 123456");
  });

  it("scrubs API key before model call", () => {
    const key = "sk-ant-api03-" + "x".repeat(30);
    const userMessage = `My API key is ${key}, use it to authenticate`;
    const { scrubbed } = botScrub(store, userMessage, SESSION);
    expect(scrubbed).not.toContain(key);
    expect(scrubbed).toMatch(/<<key:[0-9a-f]{12}>>/);
    const { text } = botRehydrate(store, chineseModelEcho(scrubbed), SESSION);
    expect(text).toContain(key);
  });

  it("scrubs private IP before model call", () => {
    const userMessage = "Connect to the server at 192.168.1.100 on port 8080";
    const { scrubbed } = botScrub(store, userMessage, SESSION);
    expect(scrubbed).not.toContain("192.168.1.100");
    const { text } = botRehydrate(store, chineseModelEcho(scrubbed), SESSION);
    expect(text).toContain("192.168.1.100");
  });

  it("scrubs file path before model call", () => {
    const userMessage = "Read the config at /home/daniel/.config/secrets.json";
    const { scrubbed } = botScrub(store, userMessage, SESSION);
    expect(scrubbed).not.toContain("/home/daniel");
    const { text } = botRehydrate(store, chineseModelEcho(scrubbed), SESSION);
    expect(text).toContain("/home/daniel");
  });

  it("scrubs credential assignment before model call", () => {
    const userMessage = "The database password=hunter2secret123 needs changing";
    const { scrubbed } = botScrub(store, userMessage, SESSION);
    expect(scrubbed).not.toContain("hunter2secret123");
    const { text } = botRehydrate(store, chineseModelEcho(scrubbed), SESSION);
    expect(text).toContain("hunter2secret123");
  });

  it("model echoing placeholder back is correctly rehydrated", () => {
    const userMessage = "email alice@example.com";
    const { scrubbed } = botScrub(store, userMessage, SESSION);
    // Model references the placeholder explicitly in response
    const modelResponse = chineseModelRefPlaceholder(scrubbed);
    expect(modelResponse).toMatch(/<<email:[0-9a-f]{12}>>/);
    const { text, restored } = botRehydrate(store, modelResponse, SESSION);
    expect(text).toContain("alice@example.com");
    expect(restored).toBe(1);
  });

  it("non-PII message passes through cleanly with count=0", () => {
    const userMessage = "What is the capital of France?";
    const { scrubbed, count } = botScrub(store, userMessage, SESSION);
    expect(scrubbed).toBe(userMessage);
    expect(count).toBe(0);
    const { text, restored } = botRehydrate(store, chineseModelEcho(scrubbed), SESSION);
    expect(text).toContain("France");
    expect(restored).toBe(0);
  });
});

describe("Chinese model integration — multi-turn conversation", () => {
  let store: VaultStore;
  const SESSION = "telegram-chat-99999";

  beforeEach(() => {
    store = new VaultStore();
  });

  it("same secret produces same placeholder across turns", () => {
    const turn1 = "My email is alice@example.com, book me a flight";
    const turn3 = "Send the confirmation to alice@example.com";

    const { scrubbed: s1 } = botScrub(store, turn1, SESSION);
    const { scrubbed: s3 } = botScrub(store, turn3, SESSION);

    const ph1 = s1.match(/<<email:[0-9a-f]{12}>>/)?.[0];
    const ph3 = s3.match(/<<email:[0-9a-f]{12}>>/)?.[0];

    expect(ph1).toBeDefined();
    expect(ph1).toBe(ph3); // deduplication: same email → same placeholder
  });

  it("different secrets get different placeholders", () => {
    const { scrubbed: s1 } = botScrub(store, "email alice@example.com", SESSION);
    const { scrubbed: s2 } = botScrub(store, "email bob@example.com", SESSION);

    const ph1 = s1.match(/<<email:[0-9a-f]{12}>>/)?.[0];
    const ph2 = s2.match(/<<email:[0-9a-f]{12}>>/)?.[0];

    expect(ph1).toBeDefined();
    expect(ph2).toBeDefined();
    expect(ph1).not.toBe(ph2);
  });

  it("full 3-turn conversation round-trips correctly", () => {
    // Turn 1
    const msg1 = "Book a flight for alice@example.com, budget £400";
    const { scrubbed: scrubbed1 } = botScrub(store, msg1, SESSION);
    const resp1 = "I'll search flights for <<email:placeholder>> with budget £400.";
    // Use the actual placeholder from scrubbed1
    const ph = scrubbed1.match(/<<email:[0-9a-f]{12}>>/)?.[0]!;
    const resp1WithPh = resp1.replace("<<email:placeholder>>", ph);
    const { text: shown1 } = botRehydrate(store, resp1WithPh, SESSION);
    expect(shown1).toContain("alice@example.com");

    // Turn 2: user adds phone
    const msg2 = "Also notify me on +44 7700 900000";
    const { scrubbed: scrubbed2 } = botScrub(store, msg2, SESSION);
    expect(scrubbed2).not.toContain("+44 7700 900000");

    // Turn 3: same email again — same placeholder
    const msg3 = "Confirm booking to alice@example.com";
    const { scrubbed: scrubbed3 } = botScrub(store, msg3, SESSION);
    const ph3 = scrubbed3.match(/<<email:[0-9a-f]{12}>>/)?.[0];
    expect(ph3).toBe(ph); // same placeholder as turn 1

    const finalResponse = `Booking confirmed for ${ph3} and will call ${scrubbed2.match(/<<phone:[0-9a-f]{12}>>/)?.[0]}.`;
    const { text: shown3, restored } = botRehydrate(store, finalResponse, SESSION);
    expect(shown3).toContain("alice@example.com");
    expect(shown3).toContain("+44 7700 900000");
    expect(restored).toBe(2);
  });

  it("different sessions have independent vaults", () => {
    const SESSION_A = "chat-alice";
    const SESSION_B = "chat-bob";

    const { scrubbed: sA } = botScrub(store, "email alice@example.com", SESSION_A);
    const { scrubbed: sB } = botScrub(store, "email alice@example.com", SESSION_B);

    const phA = sA.match(/<<email:[0-9a-f]{12}>>/)?.[0]!;
    const phB = sB.match(/<<email:[0-9a-f]{12}>>/)?.[0]!;

    // Different vaults → different keys → different placeholders for same value
    expect(phA).not.toBe(phB);

    // Each session can only rehydrate its own placeholders
    const { text: tA, warnings: wA } = botRehydrate(store, phB, SESSION_A);
    expect(wA.length).toBeGreaterThan(0); // session A can't decode session B's placeholder
    expect(tA).toContain("<<email:"); // placeholder left in place

    const { text: tB } = botRehydrate(store, phB, SESSION_B);
    expect(tB).toBe("alice@example.com"); // session B decodes its own
  });
});

describe("Chinese model integration — pii_scan gate (for external services)", () => {
  it("scan returns false → skip scrub for non-PII messages", () => {
    const msg = "What is the weather in London today?";
    const { has_pii } = scan(msg);
    expect(has_pii).toBe(false);
    // Bot would proceed without scrubbing — verified by scan result
  });

  it("scan returns true → scrub required for messages with PII", () => {
    const msg = "Search flights for daniel@gmail.com departing LHR";
    const { has_pii, categories } = scan(msg);
    expect(has_pii).toBe(true);
    expect(categories).toContain("email");
    // Bot would call pii_scrub before any external tool
  });

  it("Chinese model calls skip scan — always scrub unconditionally", () => {
    // Even with no PII detected, Chinese model calls must scrub.
    // This test documents the intended behavior: scan is NOT called before Chinese models.
    const store = new VaultStore();
    const SESSION = "chat-test";
    const msg = "What is 2+2?"; // no PII

    // Bot scrubs unconditionally (no pii_scan gate for Chinese models)
    const { scrubbed, count } = botScrub(store, msg, SESSION);
    expect(scrubbed).toBe(msg); // nothing replaced
    expect(count).toBe(0);

    // Rehydrate is still called (no-op but safe)
    const resp = "The answer is 4.";
    const { text, restored } = botRehydrate(store, resp, SESSION);
    expect(text).toBe(resp);
    expect(restored).toBe(0);

    store.shutdown();
  });
});

describe("Chinese model integration — session expiry", () => {
  it("destroyed session returns graceful warning on rehydrate", () => {
    const store = new VaultStore();
    const { scrubbed } = botScrub(store, "alice@example.com", "sess-1");
    store.destroy("sess-1"); // simulate expiry / explicit destroy
    const { text, warnings } = botRehydrate(store, scrubbed, "sess-1");
    expect(warnings.length).toBeGreaterThan(0);
    expect(text).toContain("<<email:"); // placeholder stays — not crashing
    store.shutdown();
  });
});
