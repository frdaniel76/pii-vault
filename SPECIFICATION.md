# pii-vault — Specification

## Purpose

A standalone MCP server that gives the bot an explicit, conscious tool for scrubbing PII (Personally Identifiable Information) from text before it leaves to external services, and rehydrating it after. The bot decides when to use it — it is not transparent middleware.

## Problem Statement

The bot interacts with many external services (web search, Gmail, Google Workspace, flight search, stock APIs, cloud sandboxes). When a user's message contains personal data (email, phone, credit card, API key, etc.) and the bot needs to use that data with an external service, that data leaves the local system in plaintext. This is a privacy risk.

SmartRouter already handles this at the LLM proxy layer. pii-vault handles it at the **tool layer** — for external services that are not LLMs and do not go through SmartRouter.

## Goals

- Bot can scrub PII from any text string before passing to external tools
- Scrubbed placeholders are consistent within a session (same secret → same placeholder)
- Bot can rehydrate placeholders back to originals after getting results back
- Fully local, no network dependencies, no external APIs
- Simple enough that the bot uses it reliably based on a skill doc

## Non-Goals

- Not an LLM proxy (that is SmartRouter's job)
- Not a persistent database (in-memory only, intentional)
- Not automatic/transparent (bot must call it explicitly)
- No names detection (too noisy, false positives)
- No injection scanning, canary tokens, routing logic

## Functional Requirements

### FR-1: PII Detection
- Detect 10 PII categories without vaulting (for bot to make scrub/skip decision)
- Categories: email, phone, credit card, API key/token, PEM key, private IP, UK NINO, UK postcode, file path, credentials (password=/token=/secret= assignments), high-entropy strings

### FR-2: PII Scrubbing
- Replace detected PII with opaque placeholders: `<<type:hexid>>`
- Same input value → same placeholder within a session (deduplication via HMAC)
- Encrypt original values with AES-256-GCM in-memory
- Return scrubbed text + session_id + count of items replaced

### FR-3: Rehydration
- Given scrubbed text + session_id, swap all `<<type:hexid>>` placeholders back to originals
- Decrypt each value from in-memory vault
- Fail gracefully if session expired or placeholder not found (leave placeholder in place, warn)

### FR-4: Session Management
- Sessions identified by a caller-supplied or auto-generated session_id
- 30-minute sliding TTL per session (reset on each access)
- Background sweep every 5 minutes to destroy expired sessions
- On destroy: zero AES key, placeholders become permanently unresolvable

### FR-5: Session Cleanup
- Bot can explicitly destroy a session when a task is complete
- Auto-destroy fires at TTL expiry regardless

## MCP Interface

Four tools exposed via MCP stdio transport:

### `pii_scan`
Check if text contains PII without vaulting. Fast, no side effects.
```
input:  { text: string }
output: { has_pii: boolean, count: number, categories: string[] }
```

### `pii_scrub`
Replace PII with encrypted placeholders. Creates or reuses a session vault.
```
input:  { text: string, session_id?: string }
output: { scrubbed: string, session_id: string, count: number, categories: string[] }
```

### `pii_rehydrate`
Restore placeholders to original values.
```
input:  { text: string, session_id: string }
output: { text: string, restored: number, warnings: string[] }
```

### `pii_destroy`
Explicitly destroy a session vault and zero all keys.
```
input:  { session_id: string }
output: { ok: boolean }
```

## Detection Patterns (10 categories, names excluded)

| Category       | Examples                                      | Pass |
|----------------|-----------------------------------------------|------|
| api_key        | sk-ant-..., ghp_..., Bearer ..., AIza..., JWT | 1    |
| credential     | password=xyz, token=abc, secret=123           | 1    |
| pem            | -----BEGIN RSA PRIVATE KEY-----               | 1    |
| connection_str | postgres://user:pass@host/db                  | 2    |
| email          | alice@example.com                             | 3    |
| credit_card    | 4111 1111 1111 1111                           | 3    |
| nino           | AB 123456 C                                   | 3    |
| phone          | +44 7911 123456, (555) 867-5309               | 4    |
| private_ip     | 192.168.x.x, 10.x.x.x, 172.16-31.x.x        | 4    |
| postcode       | SW1A 1AA, B33 8TH                             | 4    |
| file_path      | /home/user/..., C:\Users\...                  | 4    |
| high_entropy   | strings ≥32 chars, Shannon entropy > 4.0      | 5    |

## Security Properties

- AES-256-GCM encryption for all vaulted values
- HMAC-SHA256 deduplication (no plaintext in dedup index)
- Placeholder format: `<<type:hexid>>` — type 2-8 chars, hexid 12 hex chars
- Root key: 32 random bytes, never leaves memory
- On session destroy: root key zeroed, ciphertext permanently locked
- No logging of plaintext PII

## Constraints

- TTL: 30 minutes sliding (reset on read/write)
- Storage: in-memory only, lost on restart
- Runtime: Node.js (TypeScript compiled to JS)
- Transport: MCP stdio (standard input/output)
- No external network dependencies
- No persistent storage
