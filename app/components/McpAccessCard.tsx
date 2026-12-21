// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

import {
	DEFAULT_MCP_ACCESS,
	MCP_ACCESS_LABELS,
	MCP_ACCESS_LEVELS,
	mcpAccessAllows,
	minMcpAccess,
	type McpAccess,
} from "shared/mcp-access";

export type McpAccessTier = "mailbox" | "domain" | "org";

/** The level a tier gets when it sets none, and which tier it comes from. */
export interface InheritedMcpAccess {
	level: McpAccess;
	from: "domain" | "org" | "default";
}

/** Client-side mirror of the `mailbox > domain > org > default` order in `readMcpAccess`. */
export function inheritedMcpAccess(
	domain?: { mcpAccess?: McpAccess | null },
	org?: { mcpAccess?: McpAccess | null },
	fallback: McpAccess = DEFAULT_MCP_ACCESS,
): InheritedMcpAccess {
	if (domain?.mcpAccess) return { level: domain.mcpAccess, from: "domain" };
	if (org?.mcpAccess) return { level: org.mcpAccess, from: "org" };
	return { level: fallback, from: "default" };
}

const SOURCE_COPY: Record<InheritedMcpAccess["from"], string> = {
	domain: "set on the domain",
	org: "set for the whole org",
	default: "the default",
};

/** Label for leaving the level unset on each tier. */
const UNSET_COPY: Record<McpAccessTier, string> = {
	mailbox: "Use the domain or org level",
	domain: "Use the org level",
	org: "Default",
};

const SCOPE_COPY: Record<McpAccessTier, string> = {
	mailbox: "What Claude and other connected MCP clients may do in this mailbox.",
	domain:
		"What Claude and other connected MCP clients may do in mailboxes on this domain. A mailbox can override it.",
	org: "What Claude and other connected MCP clients may do in every mailbox. A domain or mailbox can override it.",
};

/**
 * "Claude / MCP access" section, shared by the mailbox, domain and org
 * settings pages. Picks the `mcpAccess` level that `workers/mcp/index.ts`
 * enforces on every tool call.
 *
 * Controlled: `undefined` means inherit. Levels above `ceiling` are disabled
 * because the Worker's MCP_* variables would cap them anyway.
 */
export function McpAccessCard({
	value,
	onChange,
	tier,
	inherited,
	ceiling = "full",
	allowedDomains,
}: {
	value: McpAccess | undefined;
	onChange: (next: McpAccess | undefined) => void;
	tier: McpAccessTier;
	inherited: InheritedMcpAccess;
	ceiling?: McpAccess;
	/** Org page only: domains MCP is limited to, when `MCP_ALLOWED_DOMAINS` is set. */
	allowedDomains?: string[] | null;
}) {
	const inheritedLabel = MCP_ACCESS_LABELS[minMcpAccess(inherited.level, ceiling)].label;

	const option = (
		level: McpAccess | undefined,
		label: string,
		description: string,
		blocked = false,
	) => {
		const id = `mcp-access-${tier}-${level ?? "inherit"}`;
		return (
			<label
				key={id}
				htmlFor={id}
				className={`flex items-start gap-3 ${blocked ? "opacity-50" : "cursor-pointer"}`}
			>
				<input
					id={id}
					type="radio"
					name={`mcp-access-${tier}`}
					checked={value === level}
					disabled={blocked}
					onChange={() => onChange(level)}
					className="mt-1 h-4 w-4 accent-accent shrink-0"
				/>
				<span className="flex flex-col">
					<span className="text-sm text-ink">{label}</span>
					<span className="text-xs text-ink-3 mt-0.5 max-w-md">{description}</span>
				</span>
			</label>
		);
	};

	return (
		<fieldset className="pp-card p-5">
			<legend className="sr-only">Claude / MCP access</legend>
			<div className="text-sm font-medium text-ink mb-2" aria-hidden="true">
				Claude / MCP access
			</div>
			<p className="text-xs text-ink-3 mb-4 max-w-xl">
				{SCOPE_COPY[tier]} Changes apply to their next request. Clients cannot
				change this through MCP.
			</p>
			<div className="space-y-3">
				{option(
					undefined,
					UNSET_COPY[tier],
					`Currently “${inheritedLabel}”, ${SOURCE_COPY[inherited.from]}.`,
				)}
				{MCP_ACCESS_LEVELS.map((level) =>
					option(
						level,
						MCP_ACCESS_LABELS[level].label,
						MCP_ACCESS_LABELS[level].description,
						!mcpAccessAllows(ceiling, level),
					),
				)}
			</div>
			{ceiling !== "full" && (
				<p className="text-xs text-ink-3 mt-4 max-w-xl" data-testid="mcp-access-ceiling">
					This server allows at most “{MCP_ACCESS_LABELS[ceiling].label}” here.
					The limit comes from the Worker's <code className="pp-mono">MCP_READ_ONLY</code>,{" "}
					<code className="pp-mono">MCP_ALLOWED_DOMAINS</code> and{" "}
					<code className="pp-mono">MCP_DRAFT_MAILBOXES</code> variables.
				</p>
			)}
			{allowedDomains && allowedDomains.length > 0 && (
				<p className="text-xs text-ink-3 mt-4 max-w-xl" data-testid="mcp-access-domains">
					The Worker's <code className="pp-mono">MCP_ALLOWED_DOMAINS</code> variable
					limits MCP clients to {allowedDomains.join(", ")}. Other domains stay closed.
				</p>
			)}
		</fieldset>
	);
}
