// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

import {
	DEFAULT_MCP_ACCESS,
	MCP_ACCESS_LABELS,
	MCP_ACCESS_LEVELS,
	mcpAccessAllows,
	type McpAccess,
} from "shared/mcp-access";

/**
 * "Claude / MCP access" section of the per-mailbox settings page. Picks the
 * `mcpAccess` level that `workers/mcp/index.ts` enforces on every tool call.
 *
 * Controlled: `undefined` means nothing has been chosen, and the server's
 * default level is shown as selected. Levels above `limits.ceiling` are
 * disabled because the Worker's MCP_* variables would cap them anyway.
 */
export function McpAccessCard({
	value,
	onChange,
	limits,
}: {
	value: McpAccess | undefined;
	onChange: (next: McpAccess) => void;
	/** From GET /api/v1/mailboxes/:id. Absent on older responses. */
	limits?: { default: McpAccess; ceiling: McpAccess } | null;
}) {
	const selected = value ?? limits?.default ?? DEFAULT_MCP_ACCESS;
	const ceiling = limits?.ceiling ?? "full";

	return (
		<fieldset className="pp-card p-5">
			<legend className="sr-only">Claude / MCP access</legend>
			<div className="text-sm font-medium text-ink mb-2" aria-hidden="true">
				Claude / MCP access
			</div>
			<p className="text-xs text-ink-3 mb-4 max-w-xl">
				What Claude and other connected MCP clients may do in this mailbox.
				Changes apply to their next request. Clients cannot change this
				through MCP.
			</p>
			<div className="space-y-3">
				{MCP_ACCESS_LEVELS.map((level) => {
					const { label, description } = MCP_ACCESS_LABELS[level];
					const blocked = !mcpAccessAllows(ceiling, level);
					return (
						<label
							key={level}
							htmlFor={`mcp-access-${level}`}
							className={`flex items-start gap-3 ${blocked ? "opacity-50" : "cursor-pointer"}`}
						>
							<input
								id={`mcp-access-${level}`}
								type="radio"
								name="mcp-access"
								checked={selected === level}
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
				})}
			</div>
			{ceiling !== "full" && (
				<p className="text-xs text-ink-3 mt-4 max-w-xl" data-testid="mcp-access-ceiling">
					This server allows at most “{MCP_ACCESS_LABELS[ceiling].label}” here.
					The limit comes from the Worker's <code className="pp-mono">MCP_READ_ONLY</code>,{" "}
					<code className="pp-mono">MCP_ALLOWED_DOMAINS</code> and{" "}
					<code className="pp-mono">MCP_DRAFT_MAILBOXES</code> variables.
				</p>
			)}
		</fieldset>
	);
}
