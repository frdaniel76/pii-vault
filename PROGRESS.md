# pii-vault — Progress

## Status: Complete ✓

---

## Done

- [x] Project design and architecture (2026-03-14)
- [x] SPECIFICATION.md — functional requirements, MCP interface, detection categories, security properties
- [x] ARCHITECTURE.md — module breakdown, data flow, integration plan, reuse from SmartRouter
- [x] src/patterns.ts — 10 PII regex patterns
- [x] src/detector.ts — stateless pii_scan logic
- [x] src/vault.ts — SecretVault (AES-256-GCM, HMAC dedup, 5-pass detection, deoverlap)
- [x] src/vault-store.ts — VaultStore singleton (30-min TTL, sweep, generateId)
- [x] src/server.ts — MCP stdio server, 4 tools
- [x] Unit tests: 62 tests passing across 3 test files
- [x] Bug fix: deoverlap now prefers longer match on tie (IP beats partial phone match)
- [x] Registered in ~/.clawdbot/mcp-servers.json
- [x] Skill doc: ~/.clawdbot/skills/pii-vault/skill.md

---

## To Do

### Phase 1 — Scaffold
- [ ] `package.json` — dependencies (@modelcontextprotocol/sdk, typescript)
- [ ] `tsconfig.json`
- [ ] Directory structure (`src/`, `dist/`)

### Phase 2 — Core Modules
- [ ] `src/patterns.ts` — 10 PII regex patterns (adapted from SmartRouter, names removed)
- [ ] `src/detector.ts` — stateless pii_scan logic
- [ ] `src/vault.ts` — SecretVault class (AES-256-GCM, HMAC dedup, 5-pass detection)
- [ ] `src/vault-store.ts` — VaultStore singleton (30-min TTL, sweep, session lifecycle)

### Phase 3 — MCP Server
- [ ] `src/server.ts` — MCP stdio server, 4 tool handlers

### Phase 4 — Integration
- [ ] Add entry to `~/.clawdbot/mcp-servers.json`
- [ ] Build and verify MCP tools are visible to bot
- [ ] Write `~/.clawdbot/skills/pii-vault/skill.md`

### Phase 5 — Test
- [ ] Manual test: pii_scan detects expected categories
- [ ] Manual test: pii_scrub replaces PII with placeholders
- [ ] Manual test: pii_rehydrate restores originals
- [ ] Manual test: same secret → same placeholder within session
- [ ] Manual test: expired session returns graceful warning
- [ ] Bot end-to-end: scrub before web_search, rehydrate after

---

## Notes

- Source of truth for vault logic: `~/smartrouter/src/secret-vault.ts`
- Source of truth for patterns: `~/smartrouter/src/patterns.ts`
- TTL: 30 min (smartrouter uses 4h — we intentionally diverge)
- Names detection: explicitly excluded (too noisy)
- No persistent storage by design
