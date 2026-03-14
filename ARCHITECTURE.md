# pii-vault — Architecture

## Overview

pii-vault is a single-process MCP stdio server. No HTTP, no database, no external dependencies. The bot spawns it as a subprocess; communication is via stdin/stdout using the MCP protocol.

```
┌─────────────────────────────────────────────────────────────┐
│                     Bot (moltbot/openclaw)                   │
│                                                             │
│  Bot Tool Call: pii_scrub({ text, session_id })             │
└────────────────────────────┬────────────────────────────────┘
                             │ MCP stdio (JSON-RPC)
                             ▼
┌─────────────────────────────────────────────────────────────┐
│                      pii-vault process                       │
│                                                             │
│  ┌──────────┐    ┌────────────┐    ┌───────────────────┐   │
│  │ MCP      │    │  Detector  │    │   VaultStore      │   │
│  │ Server   │───▶│  (scan)    │    │   (singleton)     │   │
│  │(stdio)   │    └────────────┘    │                   │   │
│  │          │                      │  session_id ───▶  │   │
│  │ 4 tools  │───▶────────────────▶│  SecretVault      │   │
│  └──────────┘    pii_scrub /       │   ├─ AES-256-GCM  │   │
│                  pii_rehydrate /   │   ├─ HMAC dedup   │   │
│                  pii_destroy       │   └─ 30min TTL    │   │
│                                    │                   │   │
│                                    │  sweep() 5min     │   │
│                                    └───────────────────┘   │
└─────────────────────────────────────────────────────────────┘
```

## Module Breakdown

```
~/pii-vault/
├── src/
│   ├── patterns.ts       — regex patterns for all 10 PII categories
│   ├── detector.ts       — pii_scan logic (no vault, read-only)
│   ├── vault.ts          — SecretVault class (AES-256-GCM, dedup, placeholders)
│   ├── vault-store.ts    — VaultStore singleton (session map, TTL, sweep)
│   └── server.ts         — MCP server, tool definitions, request handlers
├── dist/                 — compiled JS (gitignored)
├── package.json
├── tsconfig.json
├── SPECIFICATION.md
├── ARCHITECTURE.md
└── PROGRESS.md
```

## Module Responsibilities

### `patterns.ts`
Single source of truth for all PII detection regexes. Each pattern exported as a factory function (fresh instance on each call) to avoid `/g` lastIndex state bugs.

```typescript
export const patterns = {
  api_key:        () => /regex/gi,
  credential:     () => /regex/gi,
  pem:            () => /regex/gm,
  connection_str: () => /regex/gi,
  email:          () => /regex/gi,
  credit_card:    () => /regex/g,
  nino:           () => /regex/gi,
  phone:          () => /regex/g,
  private_ip:     () => /regex/g,
  postcode:       () => /regex/gi,
  file_path:      () => /regex/g,
}
```

Entropy detection is handled separately in `vault.ts` (algorithmic, not regex).

---

### `detector.ts`
Stateless scan — no vaulting, no side effects. Used by `pii_scan` tool.

```typescript
function scan(text: string): ScanResult {
  // Run all 10 pattern categories
  // Collect matches, de-overlap (earlier pass wins)
  // Return { has_pii, count, categories[] }
}
```

Returns only metadata — never returns the actual matched values (avoids accidental logging of PII in tool response).

---

### `vault.ts`
Core cryptographic engine. Adapted from SmartRouter's `secret-vault.ts` with:
- Names detection removed (pass 4 simplified)
- TTL reduced to 30 minutes
- Auto-destroy timer removed (VaultStore handles lifecycle)
- Dedup kept (HMAC-SHA256, same secret → same placeholder across turns)

```typescript
class SecretVault {
  private rootKey: Buffer           // 32 random bytes, AES-256 key
  private valueToId: Map<string, string>  // HMAC(value) → placeholderId
  private idToEntry: Map<string, EncryptedEntry>

  redact(text: string): { redacted: string, count: number, categories: string[] }
  rehydrate(text: string): { text: string, restored: number, warnings: string[] }
  destroy(): void                   // zero rootKey, clear maps
}

interface EncryptedEntry {
  ciphertext: Buffer
  iv: Buffer           // 12 random bytes
  authTag: Buffer      // 16 bytes GCM
  type: string         // placeholder type label
}
```

**Detection passes (sequential, higher pass = lower priority):**
```
Pass 1 (always, even inside code blocks):
  api_key, credential, pem

Pass 2 (skip code blocks):
  connection_str

Pass 3 (high-sensitivity PII):
  email, credit_card, nino

Pass 4 (context-checked):
  phone, private_ip, postcode, file_path

Pass 5 (entropy):
  strings ≥32 chars, Shannon entropy > 4.0
```

**De-overlap:** matches sorted right-to-left by index; earlier pass wins when ranges intersect.

**Placeholder format:** `<<type:hexid>>`
- `type`: category label, 2-8 lowercase chars (e.g. `email`, `key`, `cc`, `phone`)
- `hexid`: 12 hex chars = 6 random bytes ≈ 281 trillion combinations

---

### `vault-store.ts`
Global singleton managing all active sessions. Owns the session lifecycle.

```typescript
class VaultStore {
  private sessions: Map<string, SessionEntry>
  // SessionEntry = { vault: SecretVault, lastAccessAt: number }

  getOrCreate(sessionId: string): SecretVault   // creates if missing, refreshes TTL
  get(sessionId: string): SecretVault | null     // null if expired
  destroy(sessionId: string): void               // explicit destroy + zero
  sweep(): void                                  // destroy all expired (runs every 5min)
  generateId(): string                           // crypto random 16-hex session ID
}
```

**TTL logic:**
- TTL = 30 minutes sliding
- `lastAccessAt` reset on every `get` or `getOrCreate`
- `sweep()` runs on `setInterval(sweep, 5 * 60 * 1000)`
- On sweep: entries where `now - lastAccessAt > 30min` → `vault.destroy()` → remove

---

### `server.ts`
MCP stdio server. Thin layer — parses tool calls, delegates to detector/vault-store, formats responses.

```typescript
// Tool: pii_scan
// → detector.scan(text)
// → return { has_pii, count, categories }

// Tool: pii_scrub
// → sessionId = input.session_id ?? vaultStore.generateId()
// → vault = vaultStore.getOrCreate(sessionId)
// → { redacted, count, categories } = vault.redact(text)
// → return { scrubbed: redacted, session_id: sessionId, count, categories }

// Tool: pii_rehydrate
// → vault = vaultStore.get(session_id) — null → return warnings
// → { text, restored, warnings } = vault.rehydrate(text)
// → return { text, restored, warnings }

// Tool: pii_destroy
// → vaultStore.destroy(session_id)
// → return { ok: true }
```

Uses `@modelcontextprotocol/sdk` (same package used by other MCPs in the bot ecosystem).

---

## Data Flow Examples

### Happy path: bot scrubs before web_search

```
1. User: "find flights for daniel@gmail.com, budget £500"

2. Bot intent: use kiwi_ or skip_ tools (external)

3. Bot: pii_scan("daniel@gmail.com, budget £500")
   → { has_pii: true, count: 1, categories: ["email"] }

4. Bot: pii_scrub("find flights for daniel@gmail.com, budget £500", session_id: "task-flights-01")
   → { scrubbed: "find flights for <<email:a1b2c3d4e5f6>>, budget £500",
       session_id: "task-flights-01", count: 1 }

5. Bot: kiwi_search({ query: "find flights for <<email:a1b2c3d4e5f6>>, budget £500" })
   → result with placeholders (kiwi probably ignores them, uses the rest)

6. Bot: pii_rehydrate(result_text, session_id: "task-flights-01")
   → restored text shown to user

7. Bot: pii_destroy("task-flights-01")   [optional, vault auto-expires in 30min]
```

### Multi-step task (same session_id throughout)

```
session_id: "task-email-draft"

Step 1: pii_scrub(user_message)        → scrubbed_msg, session_id
Step 2: web_search(scrubbed_msg)       → search_results (may have placeholders)
Step 3: pii_scrub(search_results)      → double-scrubbed (adds any new PII found)
Step 4: gmail_draft(scrubbed_content)  → draft created safely
Step 5: pii_rehydrate(draft_preview)   → user sees real content in preview
```

### No PII detected — skip scrubbing

```
Bot: pii_scan("best coffee shops in London")
  → { has_pii: false, count: 0, categories: [] }

Bot: proceeds directly to web_search — no scrubbing needed
```

---

## Integration with Bot

### mcp-servers.json entry
```json
{
  "name": "pii-vault",
  "enabled": true,
  "description": "PII scrubber/rehydrator — scrub emails, phones, keys, cards from text before external calls, rehydrate after. Fully local, 30-min session TTL.",
  "command": "node",
  "args": ["/home/donkynotkong858/pii-vault/dist/server.js"],
  "toolPrefix": "pii_"
}
```

### Skill doc location
`~/.clawdbot/skills/pii-vault/skill.md`

Teaches the bot:
- When to call pii_scan (before any external tool use with user-provided data)
- When to escalate to pii_scrub (pii_scan returns has_pii=true)
- How to thread session_id across multi-step tasks
- When to skip (local tools, direct replies)
- When to always scrub regardless of pii_scan (user says "keep this private")

---

## What is Reused from SmartRouter

| Component | SmartRouter source | Change |
|-----------|-------------------|--------|
| Regex patterns | `src/patterns.ts` | Remove name patterns; keep 10 |
| Vault engine | `src/secret-vault.ts` | Remove names pass, remove auto-destroy timer, reduce TTL to 30min |
| Session store | `src/session-vault-store.ts` | Minimal changes, reduce TTL to 30min |
| Entropy detection | inline in secret-vault.ts | Keep as-is |

Everything else is new (MCP server layer, detector module).

---

## Size Estimate

| File | Est. lines |
|------|-----------|
| patterns.ts | ~60 |
| detector.ts | ~60 |
| vault.ts | ~200 |
| vault-store.ts | ~70 |
| server.ts | ~120 |
| **Total** | **~510** |

Dependencies: `@modelcontextprotocol/sdk`, `typescript` (dev). Nothing else.
