// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

/**
 * What MCP clients (Claude, Cursor, ...) may do in one mailbox. Stored as
 * `mcpAccess` in the mailbox settings blob and enforced by
 * `workers/mcp/index.ts` on every tool call. Levels are ordered: each one
 * includes everything before it.
 */
export const MCP_ACCESS_LEVELS = ["none", "read", "draft", "organize", "full"] as const;

export type McpAccess = (typeof MCP_ACCESS_LEVELS)[number];

/** Level for a mailbox whose owner has not chosen one. */
export const DEFAULT_MCP_ACCESS: McpAccess = "read";

export const MCP_ACCESS_LABELS: Record<McpAccess, { label: string; description: string }> = {
	none: {
		label: "No access",
		description: "MCP clients cannot see this mailbox at all.",
	},
	read: {
		label: "Read",
		description: "List, read and search mail. No changes.",
	},
	draft: {
		label: "Read and draft",
		description: "Also write and edit drafts. You send them from the app.",
	},
	organize: {
		label: "Read, draft and organize",
		description:
			"Also mark mail read and move it between folders. It cannot take mail out of Quarantine or Spam.",
	},
	full: {
		label: "Full access",
		description:
			"Also send, permanently delete, and release quarantined mail. Risky sends still need your confirmation. A malicious email could try to steer the client into using these.",
	},
};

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
