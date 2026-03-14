import { describe, it, expect } from "vitest";
import { scan } from "./detector.js";

describe("detector — pii_scan", () => {
  describe("no PII", () => {
    it("returns has_pii=false for plain text", () => {
      const r = scan("best coffee shops in London");
      expect(r.has_pii).toBe(false);
      expect(r.count).toBe(0);
      expect(r.categories).toEqual([]);
    });

    it("returns has_pii=false for empty string", () => {
      const r = scan("");
      expect(r.has_pii).toBe(false);
    });

    it("ignores public IPs (not private)", () => {
      const r = scan("Server at 8.8.8.8 and 1.1.1.1");
      expect(r.categories).not.toContain("private_ip");
    });
  });

  describe("email", () => {
    it("detects a plain email", () => {
      const r = scan("contact alice@example.com for details");
      expect(r.has_pii).toBe(true);
      expect(r.categories).toContain("email");
    });

    it("counts multiple emails", () => {
      const r = scan("email a@b.com and c@d.com");
      expect(r.count).toBeGreaterThanOrEqual(2);
    });
  });

  describe("api_key", () => {
    it("detects Anthropic API key", () => {
      const r = scan("my key is sk-ant-api03-xxxxxxxxxxxxxxxxxxxxxxxx");
      expect(r.categories).toContain("api_key");
    });

    it("detects GitHub PAT", () => {
      const r = scan("token: ghp_abcdefghijklmnopqrstuvwxyz");
      expect(r.categories).toContain("api_key");
    });

    it("detects Bearer token", () => {
      const r = scan("Authorization: Bearer eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.payload.sig");
      expect(r.categories).toContain("api_key");
    });
  });

  describe("credential", () => {
    it("detects password= assignment", () => {
      const r = scan("password=supersecret123");
      expect(r.categories).toContain("credential");
    });

    it("detects token= assignment", () => {
      const r = scan("token=abcd1234efgh");
      expect(r.categories).toContain("credential");
    });
  });

  describe("private_ip", () => {
    it("detects 192.168.x.x", () => {
      const r = scan("connect to 192.168.1.100");
      expect(r.categories).toContain("private_ip");
    });

    it("detects 10.x.x.x", () => {
      const r = scan("server at 10.0.0.5");
      expect(r.categories).toContain("private_ip");
    });

    it("does not flag public IPs", () => {
      const r = scan("DNS server 8.8.8.8");
      expect(r.categories).not.toContain("private_ip");
    });
  });

  describe("postcode", () => {
    it("detects UK postcode", () => {
      const r = scan("send it to SW1A 1AA");
      expect(r.categories).toContain("postcode");
    });
  });

  describe("nino", () => {
    it("detects UK NI number", () => {
      const r = scan("NI number: AB123456C");
      expect(r.categories).toContain("nino");
    });
  });

  describe("file_path", () => {
    it("detects Linux home path", () => {
      const r = scan("config at /home/alice/.config/app.json");
      expect(r.categories).toContain("file_path");
    });

    it("detects macOS home path", () => {
      const r = scan("found at /Users/alice/Documents");
      expect(r.categories).toContain("file_path");
    });
  });

  describe("pem", () => {
    it("detects PEM header", () => {
      const r = scan("-----BEGIN RSA PRIVATE KEY-----");
      expect(r.categories).toContain("pem");
    });
  });

  describe("mixed", () => {
    it("detects multiple categories", () => {
      const r = scan("email alice@example.com, ip 192.168.0.1, password=abc123");
      expect(r.categories.length).toBeGreaterThan(1);
      expect(r.has_pii).toBe(true);
    });
  });
});
