// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

// Per-mailbox MCP access levels, driven through the real tool set and an
// in-memory MCP client so the check on every tool is covered, not just the
// helper that computes the level.
import { describe, expect, it, vi } from "vitest";

vi.mock("agents/mcp", () => ({
	McpAgent: class {
		env: unknown;
		constructor(env: unknown) {
			this.env = env;
		}
	},
}));

import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { EmailMCP } from "../../workers/mcp/index";
import {
	effectiveMcpAccess,
	mcpAccessCeiling,
	mcpAccessDefault,
	parseMcpScope,
	restrictedMoveReason,
} from "../../workers/mcp/scope";
import { MCP_ACCESS_LEVELS, type McpAccess } from "../../shared/mcp-access";
import { MailboxSettings, parseSettingsLenient } from "../../shared/mailbox-settings";
import { preserveOwnedMailboxFields, stripDefaultEqual } from "../../workers/lib/mailbox-settings";

const MB = "me@example.com";

async function connect(opts: {
	mailboxes: Record<string, string>;
	vars?: Record<string, string>;
	folder?: string;
}) {
	const blobs = new Map(Object.entries(opts.mailboxes).map(([id, body]) => [`mailboxes/${id}.json`, body]));
	const bucket = {
		get: vi.fn(async (key: string) =>
			blobs.has(key) ? { json: async () => JSON.parse(blobs.get(key)!) } : null,
		),
		head: vi.fn(async (key: string) => (blobs.has(key) ? { key } : null)),
		list: vi.fn(async () => ({ objects: [...blobs.keys()].map((key) => ({ key })), truncated: false })),
	};
	const stub = {
		getEmails: vi.fn(async () => []),
		getEmail: vi.fn(async (id: string) => ({ id, folder_id: opts.folder ?? "inbox", body: "hi", subject: "s" })),
		updateEmail: vi.fn(async () => ({})),
		moveEmail: vi.fn(async () => true),
		deleteEmail: vi.fn(async () => []),
	};
	const env = {
		BUCKET: bucket,
		MAILBOX: { idFromName: (n: string) => n, get: () => stub },
		...opts.vars,
	};
	const mcp = new (EmailMCP as unknown as new (env: unknown) => EmailMCP)(env);
	await mcp.init();
	const [clientT, serverT] = InMemoryTransport.createLinkedPair();
	await mcp.server.connect(serverT);
	const client = new Client({ name: "test", version: "0.0.0" });
	await client.connect(clientT);
	const call = async (name: string, args: Record<string, unknown> = {}) => {
		const res = await client.callTool({ name, arguments: { mailboxId: MB, ...args } });
		return { isError: res.isError === true, text: JSON.stringify(res.content) };
	};
	return { call, stub, blobs, client };
}

const settings = (mcpAccess?: unknown) => JSON.stringify(mcpAccess === undefined ? {} : { mcpAccess });

/** Every mailbox tool with valid arguments, and the lowest level that may use it. */
const TOOL_LEVELS: Array<[string, McpAccess, Record<string, unknown>]> = [
	["list_emails", "read", {}],
	["get_email", "read", { emailId: "e1" }],
	["get_thread", "read", { threadId: "t1" }],
	["search_emails", "read", { query: "x" }],
	["draft_reply", "draft", { originalEmailId: "e1", to: "a@example.com", subject: "s", bodyHtml: "b" }],
	["create_draft", "draft", { subject: "s", bodyHtml: "b" }],
	["update_draft", "draft", { draftId: "d1", subject: "s" }],
	["mark_email_read", "organize", { emailId: "e1", read: true }],
	["move_email", "organize", { emailId: "e1", folderId: "archive" }],
	["delete_email", "full", { emailId: "e1" }],
	["send_reply", "full", { originalEmailId: "e1", to: "a@example.com", subject: "s", bodyHtml: "b" }],
	["send_email", "full", { to: "a@example.com", subject: "s", bodyHtml: "b" }],
];

describe("per-mailbox access on every tool", () => {
	it("covers every registered mailbox tool", async () => {
		const { client } = await connect({ mailboxes: {} });
		const names = (await client.listTools()).tools.map((t) => t.name).filter((n) => n !== "list_mailboxes");
		expect(TOOL_LEVELS.map(([n]) => n).sort()).toEqual(names.sort());
	});

	it.each(TOOL_LEVELS)("%s is refused at every level below %s", async (tool, needed, args) => {
		for (const level of MCP_ACCESS_LEVELS.slice(0, MCP_ACCESS_LEVELS.indexOf(needed))) {
			const { call, stub } = await connect({ mailboxes: { [MB]: settings(level) } });
			const res = await call(tool, args);
			expect(res.isError).toBe(true);
			expect(res.text).toContain(level === "none" ? "not found" : `This needs \\\\\\"${needed}\\\\\\" access`);
			for (const fn of Object.values(stub)) expect(fn).not.toHaveBeenCalled();
		}
	});

	it("defaults to read-only when no level is set", async () => {
		const { call, stub } = await connect({ mailboxes: { [MB]: settings() } });
		expect((await call("list_emails")).isError).toBe(false);
		expect((await call("delete_email", { emailId: "e1" })).isError).toBe(true);
		expect(stub.deleteEmail).not.toHaveBeenCalled();
	});

	it("applies a changed level to the next call", async () => {
		const { call, blobs, stub } = await connect({ mailboxes: { [MB]: settings("full") } });
		expect((await call("delete_email", { emailId: "e1" })).isError).toBe(false);
		blobs.set(`mailboxes/${MB}.json`, settings("read"));
		expect((await call("delete_email", { emailId: "e1" })).isError).toBe(true);
		expect(stub.deleteEmail).toHaveBeenCalledTimes(1);
	});

	it("gives no access when the settings blob is unreadable or the level unknown", async () => {
		for (const blob of ["{not json", "null", settings("everything")]) {
			const { call } = await connect({ mailboxes: { [MB]: blob } });
			expect((await call("list_emails")).text).toContain("not found");
		}
	});

	it("list_mailboxes hides closed mailboxes and reports the level of the rest", async () => {
		const { client } = await connect({
			mailboxes: { [MB]: settings("organize"), "b@example.com": settings(), "c@example.com": settings("none") },
		});
		const res = await client.callTool({ name: "list_mailboxes", arguments: {} });
		const rows = JSON.parse((res.content as Array<{ text: string }>)[0].text) as Array<{ id: string; access: string }>;
		expect(rows.map((r) => [r.id, r.access])).toEqual([[MB, "organize"], ["b@example.com", "read"]]);
	});
});

describe("move_email", () => {
	it("moves ordinary mail with organize access", async () => {
		const { call, stub } = await connect({ mailboxes: { [MB]: settings("organize") } });
		expect((await call("move_email", { emailId: "e1", folderId: "archive" })).isError).toBe(false);
		expect(stub.moveEmail).toHaveBeenCalledWith("e1", "archive");
	});

	it("releases quarantined mail only with full access", async () => {
		const organize = await connect({ mailboxes: { [MB]: settings("organize") }, folder: "quarantine" });
		expect((await organize.call("move_email", { emailId: "e1", folderId: "inbox" })).isError).toBe(true);
		expect(organize.stub.moveEmail).not.toHaveBeenCalled();

		const full = await connect({ mailboxes: { [MB]: settings("full") }, folder: "quarantine" });
		expect((await full.call("move_email", { emailId: "e1", folderId: "inbox" })).isError).toBe(false);
	});

	it("explains restricted moves", () => {
		expect(restrictedMoveReason("spam", "inbox")).toContain("Quarantine or Spam");
		expect(restrictedMoveReason("inbox", "draft")).toContain("Drafts or Sent");
		expect(restrictedMoveReason("inbox", " SENT ")).toContain("Drafts or Sent");
		expect(restrictedMoveReason("inbox", "quarantine")).toBeNull();
		expect(restrictedMoveReason("inbox", "trash")).toBeNull();
	});
});

describe("Worker variables cap the mailbox level", () => {
	const scope = parseMcpScope({
		MCP_READ_ONLY: "true",
		MCP_ALLOWED_DOMAINS: "example.com",
		MCP_DRAFT_MAILBOXES: "support@example.com",
	});

	it("computes the ceiling and default", () => {
		expect(mcpAccessCeiling(scope, MB)).toBe("read");
		expect(mcpAccessCeiling(scope, "support@example.com")).toBe("draft");
		expect(mcpAccessCeiling(scope, "me@other.test")).toBe("none");
		expect(mcpAccessCeiling(parseMcpScope({}), MB)).toBe("full");
		expect(mcpAccessDefault(scope, "support@example.com")).toBe("draft");
		expect(mcpAccessDefault(scope, "me@other.test")).toBe("none");
		expect(mcpAccessDefault(parseMcpScope({}), MB)).toBe("read");
	});

	it("never lets a mailbox level exceed the ceiling, but lets it go lower", () => {
		expect(effectiveMcpAccess(scope, MB, { mcpAccess: "full" })).toBe("read");
		expect(effectiveMcpAccess(scope, "support@example.com", { mcpAccess: "full" })).toBe("draft");
		expect(effectiveMcpAccess(scope, "support@example.com", { mcpAccess: "read" })).toBe("read");
		expect(effectiveMcpAccess(scope, "support@example.com", {})).toBe("draft");
	});
});

describe("mcpAccess in the settings blob", () => {
	it("rejects unknown levels on write and closes the mailbox on read, keeping other settings", () => {
		expect(MailboxSettings.safeParse({ mcpAccess: "admin" }).success).toBe(false);
		expect(parseSettingsLenient(MailboxSettings, { mcpAccess: "admin", agentModel: "x" })).toEqual({
			mcpAccess: "none",
			agentModel: "x",
		});
	});

	it("keeps explicit levels and survives a PUT that omits the key", () => {
		for (const level of MCP_ACCESS_LEVELS) {
			expect(stripDefaultEqual({ mcpAccess: level })).toEqual({ mcpAccess: level });
		}
		expect(preserveOwnedMailboxFields({ mcpAccess: "none" }, {}).mcpAccess).toBe("none");
		expect(preserveOwnedMailboxFields({ mcpAccess: "none" }, { mcpAccess: "draft" }).mcpAccess).toBe("draft");
	});
});
