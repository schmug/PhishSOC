// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

import { z } from "zod";

/**
 * What MCP clients (Claude, Cursor, ...) may do in one mailbox. Stored as
 * `mcpAccess` in the mailbox, domain or org settings blob, resolved
 * `mailbox > domain > org > default`, and enforced by `workers/mcp/index.ts`
 * on every tool call. Levels are ordered: each one includes everything before it.
 */
export const MCP_ACCESS_LEVELS = ["none", "read", "draft", "organize", "full"] as const;

export type McpAccess = (typeof MCP_ACCESS_LEVELS)[number];

/** Level when no settings tier has chosen one. */
export const DEFAULT_MCP_ACCESS: McpAccess = "read";

export const MCP_ACCESS_LABELS: Record<McpAccess, { label: string; description: string }> = {
	none: {
		label: "No access",
		description: "MCP clients cannot see the mailbox at all.",
	},
	read: {
		label: "Read",
		description: "List, read and search mail. No changes.",
	},
	draft: {
		label: "Read and draft",
		description: "Also write and edit drafts, and ask you to approve sending an email.",
	},
	organize: {
		label: "Read, draft and organize",
		description:
			"Also mark mail read and move it between folders. It cannot take mail out of Quarantine or Spam.",
	},
	full: {
		label: "Full access",
		description:
			"Also permanently delete, release quarantined mail, and send internal mail without asking. Other sends need your approval. A malicious email could try to steer the client into using these.",
	},
};

/**
 * Settings-blob field, shared by all three tiers. Absent = inherit, so explicit
 * values are never stripped as defaults. `null` is only a write instruction: a
 * settings PUT uses it to go back to inheriting, since leaving the key out
 * keeps the stored level (see `keepMcpAccess` in workers/lib/mailbox-settings.ts).
 */
export const McpAccessField = z.enum(MCP_ACCESS_LEVELS).nullish();

export function isMcpAccess(value: unknown): value is McpAccess {
	return (MCP_ACCESS_LEVELS as readonly unknown[]).includes(value);
}

/** True when `level` includes everything `needed` allows. */
export function mcpAccessAllows(level: McpAccess, needed: McpAccess): boolean {
	return MCP_ACCESS_LEVELS.indexOf(level) >= MCP_ACCESS_LEVELS.indexOf(needed);
}

/** The more restrictive of two levels. */
export function minMcpAccess(a: McpAccess, b: McpAccess): McpAccess {
	return mcpAccessAllows(a, b) ? b : a;
}
