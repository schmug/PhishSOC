// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

/** The follow-up tools, and the record of what a client changed. */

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

const item = { thread_id: "t", email_id: "e", subject: "Hi", sender: "d@y.test", date: "2026-12-01", reason: "replied", due_at: null, note: "", set_by: null, set_by_agent: false, has_draft: false };

async function connect(settings: Record<string, unknown>, clientName = "Claude <b>Code</b>") {
	const stub = {
		listFollowUps: vi.fn(async () => ({ now: [item], later: [{ ...item, reason: "waiting" }] })),
		setFollowUp: vi.fn(async () => true),
		moveEmail: vi.fn(async () => true),
		getEmail: vi.fn(async () => ({ id: "e", folder_id: "inbox" })),
		getActionTarget: vi.fn(async () => ({ subject: "Hi", thread_id: "t", folder_id: "inbox", read: 0 })),
		recordAgentAction: vi.fn(async (_: unknown) => {}),
	};
	const env = {
		BUCKET: {
			get: async (k: string) => {
				const id = k.match(/^mailboxes\/(.+)\.json$/)?.[1];
				return id && settings[id] ? { json: async () => settings[id] } : null;
			},
			head: async () => null,
			list: async () => ({ objects: Object.keys(settings).map((id) => ({ key: `mailboxes/${id}.json` })), truncated: false }),
		},
		MAILBOX: { idFromName: (n: string) => n, get: () => stub },
	};
	const mcp = new (EmailMCP as unknown as new (env: unknown) => EmailMCP)(env);
	await mcp.init();
	const [clientT, serverT] = InMemoryTransport.createLinkedPair();
	await mcp.server.connect(serverT);
	const client = new Client({ name: clientName, version: "0.0.0" });
	await client.connect(clientT);
	const call = async (name: string, args: Record<string, unknown>) => {
		const res = await client.callTool({ name, arguments: args });
		return { isError: res.isError === true, data: JSON.parse((res.content as Array<{ text: string }>)[0].text) };
	};
	return { call, stub };
}

afterEach(() => vi.restoreAllMocks());

describe("follow-up tools", () => {
	it("lists across readable mailboxes in compact rows", async () => {
		const { call, stub } = await connect({
			"a@x.test": {}, "no@x.test": { mcpAccess: "none" }, "trap@x.test": { honeypot: { enabled: true } },
		});
		const { data } = await call("list_follow_ups", {});
		expect(stub.listFollowUps).toHaveBeenCalledTimes(1);
		expect(data).toMatchObject({ needs_action_total: 1, later_total: 1 });
		expect(data.needs_action[0]).toEqual({ mailbox: "a@x.test", thread_id: "t", email_id: "e", subject: "Hi", sender: "d@y.test", date: "2026-12-01", reason: "replied" });
		expect(data).not.toHaveProperty("later");
	});

	it("records who set a follow-up, by the client's cleaned name", async () => {
		const { call, stub } = await connect({ "a@x.test": { mcpAccess: "organize" } });
		await call("set_follow_up", { mailboxId: "a@x.test", threadId: "t", state: "waiting", dueAt: "2026-12-09", note: " Chase " });
		expect(stub.setFollowUp).toHaveBeenCalledWith(
			"a@x.test", "t", { state: "waiting", dueAt: "2026-12-09", note: "Chase" }, { name: "Claude bCodeb", agent: true },
		);
		stub.setFollowUp.mockResolvedValue(false);
		expect((await call("set_follow_up", { mailboxId: "a@x.test", threadId: "zz", state: "done" })).isError).toBe(true);
	});
});

describe("the agent log", () => {
	const args = { mailboxId: "a@x.test", emailId: "e", folderId: "archive" };

	it("records a move with where the mail was", async () => {
		const { call, stub } = await connect({ "a@x.test": { mcpAccess: "organize" } });
		await call("move_email", args);
		expect(stub.recordAgentAction).toHaveBeenCalledWith(
			expect.objectContaining({ action: "move", emailId: "e", detail: "archive", before: expect.objectContaining({ folder_id: "inbox" }) }),
		);
	});

	it("records nothing for a failed move, and a failed record doesn't fail the move", async () => {
		vi.spyOn(console, "error").mockImplementation(() => {});
		const { call, stub } = await connect({ "a@x.test": { mcpAccess: "organize" } });
		stub.recordAgentAction.mockRejectedValue(new Error("down"));
		expect((await call("move_email", args)).isError).toBe(false);
		stub.recordAgentAction.mockClear();
		stub.moveEmail.mockResolvedValue(false);
		expect((await call("move_email", args)).isError).toBe(true);
		expect(stub.recordAgentAction).not.toHaveBeenCalled();
	});
});
