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
	mcpAccessCeiling,
	mcpAccessDefault,
	mcpTierCeiling,
	parseMcpScope,
	readMcpAccess,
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
		setFollowUp: vi.fn(async () => true),
		getActionTarget: vi.fn(async () => null),
		claimConversation: vi.fn(async () => ({ status: "claimed" })),
		recordAgentAction: vi.fn(async () => {}),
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
	["check_mail", "read", { mailboxIds: [MB] }],
	["list_follow_ups", "read", { mailboxIds: [MB] }],
	["list_emails", "read", {}],
	["get_email", "read", { emailId: "e1" }],
	["get_thread", "read", { threadId: "t1" }],
	["search_emails", "read", { query: "x" }],
	["claim_conversation", "draft", { agent: "Support desk", threadId: "t1" }],
	["draft_reply", "draft", { agent: "Support desk", originalEmailId: "e1", to: "a@example.com", subject: "s", bodyHtml: "b" }],
	["create_draft", "draft", { agent: "Support desk", subject: "s", bodyHtml: "b" }],
	["update_draft", "draft", { agent: "Support desk", draftId: "d1", subject: "s" }],
	["mark_email_read", "organize", { emailId: "e1", read: true }],
	["move_email", "organize", { emailId: "e1", folderId: "archive" }],
	["set_follow_up", "organize", { threadId: "t1", state: "done" }],
	["delete_email", "full", { emailId: "e1" }],
	["get_send_request", "read", { requestId: "r1" }],
	["send_reply", "draft", { agent: "Support desk", originalEmailId: "e1", to: "a@example.com", subject: "s", bodyHtml: "b" }],
	["send_email", "draft", { to: "a@example.com", subject: "s", bodyHtml: "b" }],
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

	it("never lets a level exceed the ceiling, but lets it go lower", async () => {
		const level = (id: string, blob: string) => readMcpAccess(fakeBucket({ [`mailboxes/${id}.json`]: blob }), scope, id);
		expect(await level(MB, settings("full"))).toBe("read");
		expect(await level("support@example.com", settings("full"))).toBe("draft");
		expect(await level("support@example.com", settings("read"))).toBe("read");
		expect(await level("support@example.com", settings())).toBe("draft");
	});

	it("reports the ceiling for a domain and the org", () => {
		expect(mcpTierCeiling(scope, "example.com")).toBe("draft");
		expect(mcpTierCeiling(scope, "other.test")).toBe("none");
		expect(mcpTierCeiling(scope)).toBe("draft");
		expect(mcpTierCeiling(parseMcpScope({ MCP_READ_ONLY: "1" }), "example.com")).toBe("read");
		expect(mcpTierCeiling(parseMcpScope({}))).toBe("full");
	});
});

function fakeBucket(blobs: Record<string, string>, failing: string[] = []) {
	const get = vi.fn(async (key: string) => {
		if (failing.includes(key)) throw new Error("R2 unavailable");
		return key in blobs ? { json: async () => JSON.parse(blobs[key]) } : null;
	});
	return { get } as unknown as Pick<R2Bucket, "get"> & { get: typeof get };
}

describe("inheritance: mailbox > domain > org > default", () => {
	const scope = parseMcpScope({});
	const MAILBOX = `mailboxes/${MB}.json`;
	const DOMAIN = "domains/example.com.json";
	const ORG = "org/settings.json";

	it.each([
		["mailbox wins", { [MAILBOX]: settings("none"), [DOMAIN]: settings("full"), [ORG]: settings("full") }, "none"],
		["mailbox can go above its domain", { [MAILBOX]: settings("organize"), [DOMAIN]: settings("none") }, "organize"],
		["domain beats org", { [MAILBOX]: settings(), [DOMAIN]: settings("draft"), [ORG]: settings("none") }, "draft"],
		["org applies when nothing closer does", { [MAILBOX]: settings(), [DOMAIN]: settings(), [ORG]: settings("none") }, "none"],
		["null means inherit", { [MAILBOX]: settings(null), [DOMAIN]: settings("draft") }, "draft"],
		["default when no tier sets one", { [MAILBOX]: settings() }, "read"],
	] as Array<[string, Record<string, string>, McpAccess]>)("%s", async (_name, blobs, expected) => {
		expect(await readMcpAccess(fakeBucket(blobs), scope, MB)).toBe(expected);
	});

	it("matches the domain blob whatever the case of the mailbox address", async () => {
		const bucket = fakeBucket({ "mailboxes/Me@Example.COM.json": settings(), [DOMAIN]: settings("none") });
		expect(await readMcpAccess(bucket, scope, "Me@Example.COM")).toBe("none");
	});

	it("gives no access when an inherited tier can't be read or is malformed", async () => {
		const blobs = { [MAILBOX]: settings(), [DOMAIN]: settings(), [ORG]: settings("read") };
		expect(await readMcpAccess(fakeBucket(blobs, [DOMAIN]), scope, MB)).toBe("none");
		expect(await readMcpAccess(fakeBucket(blobs, [ORG]), scope, MB)).toBe("none");
		expect(await readMcpAccess(fakeBucket({ ...blobs, [ORG]: "{oops" }), scope, MB)).toBe("none");
	});

	it("reads each shared tier once when given a shared map", async () => {
		const bucket = fakeBucket({
			[MAILBOX]: settings(),
			"mailboxes/b@example.com.json": settings(),
			[ORG]: settings("draft"),
		});
		const shared = new Map();
		await Promise.all([MB, "b@example.com"].map((id) => readMcpAccess(bucket, scope, id, shared)));
		expect(bucket.get.mock.calls.filter(([key]) => key === ORG)).toHaveLength(1);
	});

	it("enforces a domain level on tool calls", async () => {
		const { call, blobs, stub } = await connect({ mailboxes: { [MB]: settings() } });
		blobs.set(DOMAIN, settings("organize"));
		expect((await call("mark_email_read", { emailId: "e1", read: true })).isError).toBe(false);
		blobs.set(DOMAIN, settings("none"));
		expect((await call("mark_email_read", { emailId: "e1", read: true })).text).toContain("not found");
		expect(stub.updateEmail).toHaveBeenCalledTimes(1);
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

	it("goes back to inheriting on an explicit null", () => {
		expect("mcpAccess" in preserveOwnedMailboxFields({ mcpAccess: "none" }, { mcpAccess: null })).toBe(false);
	});
});
