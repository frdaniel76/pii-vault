#!/usr/bin/env node
/**
 * pii-vault MCP server — stdio transport.
 * Exposes 4 tools: pii_scan, pii_scrub, pii_rehydrate, pii_destroy
 */

import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import {
  CallToolRequestSchema,
  ListToolsRequestSchema,
} from "@modelcontextprotocol/sdk/types.js";

import { scan } from "./detector.js";
import { vaultStore } from "./vault-store.js";

const server = new Server(
  { name: "pii-vault", version: "1.0.0" },
  { capabilities: { tools: {} } },
);

// ── Tool definitions ──────────────────────────────────────────────────────────

server.setRequestHandler(ListToolsRequestSchema, async () => ({
  tools: [
    {
      name: "pii_scan",
      description:
        "Check if text contains PII (emails, phones, API keys, credit cards, etc.) without vaulting. " +
        "Use this to decide whether to call pii_scrub. Fast, no side effects.",
      inputSchema: {
        type: "object",
        properties: {
          text: { type: "string", description: "Text to scan for PII" },
        },
        required: ["text"],
      },
    },
    {
      name: "pii_scrub",
      description:
        "Replace PII in text with encrypted placeholders (e.g. <<email:a1b2c3d4e5f6>>). " +
        "Use before passing user data to external services. " +
        "Pass the returned session_id to pii_rehydrate when you get results back.",
      inputSchema: {
        type: "object",
        properties: {
          text: { type: "string", description: "Text to scrub" },
          session_id: {
            type: "string",
            description:
              "Session ID to reuse an existing vault (for multi-step tasks). Omit to create a new session.",
          },
        },
        required: ["text"],
      },
    },
    {
      name: "pii_rehydrate",
      description:
        "Restore PII placeholders back to original values. " +
        "Use after getting results back from external services, before showing output to the user.",
      inputSchema: {
        type: "object",
        properties: {
          text: { type: "string", description: "Text containing <<type:hexid>> placeholders" },
          session_id: { type: "string", description: "Session ID returned by pii_scrub" },
        },
        required: ["text", "session_id"],
      },
    },
    {
      name: "pii_destroy",
      description:
        "Explicitly destroy a session vault and zero all encryption keys. " +
        "Optional — vaults auto-expire after 30 minutes of inactivity.",
      inputSchema: {
        type: "object",
        properties: {
          session_id: { type: "string", description: "Session ID to destroy" },
        },
        required: ["session_id"],
      },
    },
  ],
}));

// ── Tool handlers ─────────────────────────────────────────────────────────────

server.setRequestHandler(CallToolRequestSchema, async (request) => {
  const { name, arguments: args } = request.params;

  if (name === "pii_scan") {
    const text = args?.["text"];
    if (typeof text !== "string") {
      return { content: [{ type: "text", text: "Error: text must be a string" }], isError: true };
    }
    const result = scan(text);
    return {
      content: [{ type: "text", text: JSON.stringify(result) }],
    };
  }

  if (name === "pii_scrub") {
    const text = args?.["text"];
    const sessionId = args?.["session_id"];
    if (typeof text !== "string") {
      return { content: [{ type: "text", text: "Error: text must be a string" }], isError: true };
    }
    const id = typeof sessionId === "string" ? sessionId : vaultStore.generateId();
    const vault = vaultStore.getOrCreate(id);
    const { redacted, count, categories } = vault.redact(text);
    return {
      content: [
        {
          type: "text",
          text: JSON.stringify({ scrubbed: redacted, session_id: id, count, categories }),
        },
      ],
    };
  }

  if (name === "pii_rehydrate") {
    const text = args?.["text"];
    const sessionId = args?.["session_id"];
    if (typeof text !== "string" || typeof sessionId !== "string") {
      return {
        content: [{ type: "text", text: "Error: text and session_id are required strings" }],
        isError: true,
      };
    }
    const vault = vaultStore.get(sessionId);
    if (!vault) {
      return {
        content: [
          {
            type: "text",
            text: JSON.stringify({
              text,
              restored: 0,
              warnings: [`session '${sessionId}' not found or expired`],
            }),
          },
        ],
      };
    }
    const result = vault.rehydrate(text);
    return {
      content: [{ type: "text", text: JSON.stringify(result) }],
    };
  }

  if (name === "pii_destroy") {
    const sessionId = args?.["session_id"];
    if (typeof sessionId !== "string") {
      return {
        content: [{ type: "text", text: "Error: session_id must be a string" }],
        isError: true,
      };
    }
    const ok = vaultStore.destroy(sessionId);
    return {
      content: [{ type: "text", text: JSON.stringify({ ok }) }],
    };
  }

  return {
    content: [{ type: "text", text: `Error: unknown tool '${name}'` }],
    isError: true,
  };
});

// ── Start ─────────────────────────────────────────────────────────────────────

async function main() {
  const transport = new StdioServerTransport();
  await server.connect(transport);
  process.stderr.write("pii-vault MCP server running\n");
}

main().catch((err) => {
  process.stderr.write(`Fatal: ${err}\n`);
  process.exit(1);
});
