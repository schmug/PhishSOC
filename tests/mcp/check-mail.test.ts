// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

/** check_mail and search_emails read several mailboxes in one call, within each one's access level. */

import { afterEach, describe, expect, it, vi } from "vitest";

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

type Mail = { id: string; date: string };

async function connect(
	mailboxes: Record<string, { settings?: unknown; mail?: Mail[]; broken?: boolean; acl?: unknown }>,
	vars: Record<string, string> = {},
) {
	const searches: Record<string, unknown> = {};
	const env = {
		BUCKET: {
			get: async (key: string) => {
				const m = key.match(/^mailboxes\/(.+)\.json$/);
				const box = m && mailboxes[m[1]];
				if (box) return { json: async () => box.settings ?? {} };
				const acl = Object.entries(mailboxes).find(([id, b]) => b.acl && key.includes(id) && !m);
				return acl ? { json: async () => acl[1].acl } : null;
			},
			head: async () => null,
			list: async () => ({ objects: Object.keys(mailboxes).map((id) => ({ key: `mailboxes/${id}.json` })), truncated: false }),
		},
		MAILBOX: {
			idFromName: (n: string) => n,
			get: (id: string) => ({
				searchEmails: async (o: { limit: number }) => {
					searches[id] = o;
					if (mailboxes[id].broken) throw new Error("down");
					return (mailboxes[id].mail ?? []).slice(0, o.limit);
				},
				countSearchResults: async () => (mailboxes[id].mail ?? []).length,
			}),
		},
		...vars,
	};
	const mcp = new (EmailMCP as unknown as new (env: unknown) => EmailMCP)(env);
	await mcp.init();
	const [clientT, serverT] = InMemoryTransport.createLinkedPair();
	await mcp.server.connect(serverT);
	const client = new Client({ name: "test", version: "0.0.0" });
	await client.connect(clientT);
	const call = async (name: string, args: Record<string, unknown> = {}) => {
		const res = await client.callTool({ name, arguments: args });
		const text = (res.content as Array<{ text: string }>)[0].text;
		return { isError: res.isError === true, text, data: res.isError ? null : JSON.parse(text) };
	};
	return { call, searches };
}

const mail = (id: string, hour: number): Mail => ({ id, date: `2026-12-01T${String(hour).padStart(2, "0")}:00:00.000Z` });

describe("check_mail", () => {
	afterEach(() => vi.restoreAllMocks());

	it("merges unread inbox mail from every readable mailbox, newest first", async () => {
		const { call, searches } = await connect({
			"a@x.test": { mail: [mail("a2", 12), mail("a1", 8)] },
			"b@x.test": { mail: [mail("b1", 10)] },
			"empty@x.test": {},
			"none@x.test": { settings: { mcpAccess: "none" }, mail: [mail("secret", 13)] },
		});
		const { data } = await call("check_mail", { since: "2026-12-01T01:00:00-05:00", limit: 2 });
		expect(data.emails.map((e: { mailbox: string; id: string }) => [e.mailbox, e.id])).toEqual([["a@x.test", "a2"], ["b@x.test", "b1"]]);
		expect(data).toMatchObject({ total: 3, counts: { "a@x.test": 2, "b@x.test": 1 } });
		expect(data).not.toHaveProperty("unavailable");
		expect(Object.keys(searches)).not.toContain("none@x.test");
		expect(searches["a@x.test"]).toMatchObject({ folder: "inbox", is_read: false, date_start: "2026-12-01T06:00:00.000Z" });
		expect(Date.parse(data.checked_at)).not.toBeNaN();
	});

	it("skips honeypots and hidden mailboxes unless named", async () => {
		const { call } = await connect({
			"trap@x.test": { settings: { honeypot: { enabled: true } }, mail: [mail("lure", 9)] },
			"quiet@x.test": { settings: { hideFromAllInboxes: true }, mail: [mail("q", 9)] },
		});
		expect((await call("check_mail")).data.total).toBe(0);
		expect((await call("check_mail", { mailboxIds: ["quiet@x.test"] })).data.total).toBe(1);
		const found = (await call("search_emails", { query: "x" })).data;
		expect(found.emails.map((e: { id: string }) => e.id)).toEqual(["q"]);
	});

	it("names a mailbox it couldn't read instead of leaving it out", async () => {
		vi.spyOn(console, "error").mockImplementation(() => {});
		const { call } = await connect({ "a@x.test": { mail: [mail("a", 9)] }, "b@x.test": { broken: true } });
		expect((await call("check_mail")).data).toMatchObject({ total: 1, unavailable: ["b@x.test"] });
	});

	it("refuses the whole call when a named mailbox isn't allowed", async () => {
		const { call } = await connect(
			{ "a@x.test": { mail: [mail("a", 9)] }, "b@other.test": { mail: [mail("b", 9)] }, "c@x.test": { settings: { mcpAccess: "none" } } },
			{ MCP_ALLOWED_DOMAINS: "x.test" },
		);
		for (const id of ["b@other.test", "c@x.test"]) {
			const res = await call("check_mail", { mailboxIds: ["a@x.test", id] });
			expect(res.isError).toBe(true);
			expect(res.text).toContain("not found");
		}
		expect((await call("check_mail")).data.total).toBe(1);
	});

	it("rejects a date it can't read", async () => {
		const { call } = await connect({ "a@x.test": {} });
		const res = await call("check_mail", { since: "last tuesday" }).catch((e) => ({ isError: true, text: String(e) }));
		expect(res.isError).toBe(true);
	});
});

describe("search_emails", () => {
	it("passes its filters on, for one mailbox or all", async () => {
		const { call, searches } = await connect({ "a@x.test": { mail: [mail("a", 9)] }, "b@x.test": {} });
		await call("search_emails", { mailboxId: "a@x.test", from: "dana", unread: false, hasAttachment: true, until: "2026-12-02" });
		expect(searches).toEqual({
			"a@x.test": expect.objectContaining({ from: "dana", is_read: true, has_attachment: true, date_end: "2026-12-02T00:00:00.000Z" }),
		});
		await call("search_emails", { query: "invoice" });
		expect(searches["b@x.test"]).toMatchObject({ query: "invoice" });
	});
});
