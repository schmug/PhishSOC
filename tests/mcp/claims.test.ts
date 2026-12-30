// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

/** Every MCP tool that answers someone checks which agent has the conversation. */

import { describe, expect, it, vi } from "vitest";

vi.mock("agents/mcp", () => ({
	McpAgent: class {
		env: unknown;
		constructor(env: unknown) {
			this.env = env;
		}
	},
}));
const lib = vi.hoisted(() => ({
	toolDraftReply: vi.fn(async () => ({ status: "draft_saved", draftId: "d" })),
	toolDraftEmail: vi.fn(async () => ({ status: "draft_saved", draftId: "d", threadId: "t" })),
	toolUpdateDraft: vi.fn(async () => ({ status: "updated" })),
	toolSendReply: vi.fn(async () => ({ status: "sent", messageId: "m" })),
	requestSend: vi.fn(async () => ({ status: "pending_approval" })),
}));
vi.mock("../../workers/lib/tools", async (orig) => ({ ...(await orig<object>()), ...lib }));
vi.mock("../../workers/lib/send-requests", async (orig) => ({ ...(await orig<object>()), requestSend: lib.requestSend }));

import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import type { ClaimResult } from "../../shared/follow-up";
import { EmailMCP } from "../../workers/mcp/index";

const MB = "support@x.test";
const claimed: ClaimResult = { status: "claimed", thread_id: "t", until: "2026-12-30T14:00:00.000Z", has_draft: false, already_answered: false, awaiting_approval: false, follow_up: null };
const held: ClaimResult = { status: "held", by: "Press desk", until: "2026-12-30T14:00:00.000Z" };

async function connect(claim: ClaimResult, mcpAccess = "organize") {
	vi.clearAllMocks();
	const stub = {
		claimConversation: vi.fn(async (_targets: object[], _agent: string) => claim),
		releaseClaim: vi.fn(async () => true),
		getActionTarget: vi.fn(async () => null),
		recordAgentAction: vi.fn(async (_: object) => {}),
	};
	const mcp = new (EmailMCP as unknown as new (env: unknown) => EmailMCP)({
		BUCKET: { get: async (k: string) => (k === `mailboxes/${MB}.json` ? { json: async () => ({ mcpAccess }) } : null) },
		MAILBOX: { idFromName: (n: string) => n, get: () => stub },
	});
	await mcp.init();
	const [clientT, serverT] = InMemoryTransport.createLinkedPair();
	await mcp.server.connect(serverT);
	const client = new Client({ name: "Claude", version: "0.0.0" });
	await client.connect(clientT);
	const call = async (name: string, args: Record<string, unknown>) => {
		const res = await client.callTool({ name, arguments: { mailboxId: MB, ...args } });
		return { isError: res.isError === true, text: (res.content as Array<{ text: string }>)[0].text };
	};
	return { call, stub };
}

const mail = { to: "a@y.test", subject: "Re: key", bodyHtml: "<p>Hi</p>" };
const ANSWERS: Array<[string, Record<string, unknown>, object, () => unknown]> = [
	["draft_reply", { ...mail, originalEmailId: "e" }, { emailId: "e" }, () => lib.toolDraftReply],
	["create_draft", { ...mail, in_reply_to: "e" }, { emailId: "e" }, () => lib.toolDraftEmail],
	["create_draft", { ...mail, thread_id: "t" }, { threadId: "t" }, () => lib.toolDraftEmail],
	["update_draft", { draftId: "d", subject: "s" }, { emailId: "d" }, () => lib.toolUpdateDraft],
	["send_reply", { ...mail, originalEmailId: "e" }, { emailId: "e" }, () => lib.requestSend],
];

describe("answering a conversation", () => {
	it.each(ANSWERS)("%s claims it under the agent's name (%#)", async (tool, args, target, fn) => {
		const { call, stub } = await connect(claimed);
		expect((await call(tool, { ...args, agent: "Support desk" })).isError).toBe(false);
		expect(stub.claimConversation).toHaveBeenCalledWith([target], "Support desk");
		expect(fn()).toHaveBeenCalledTimes(1);
		expect(JSON.stringify((fn() as ReturnType<typeof vi.fn>).mock.calls[0])).toContain('"draftedBy":"Support desk"');
		if (tool === "send_reply") {
			expect(lib.requestSend).toHaveBeenCalledWith(expect.anything(), undefined, MB, expect.objectContaining({ agent: "Support desk" }));
		}
	});

	it.each(ANSWERS)("%s does nothing while another agent has it (%#)", async (tool, args, _target, fn) => {
		const { call, stub } = await connect(held);
		const res = await call(tool, { ...args, agent: "Support desk" });
		expect(res.isError).toBe(true);
		expect(res.text).toContain("Press desk");
		expect(fn()).not.toHaveBeenCalled();
		expect(stub.recordAgentAction).not.toHaveBeenCalled();
	});

	it.each(ANSWERS)("%s needs a name that tells agents apart (%#)", async (tool, args, _target, fn) => {
		const { call, stub } = await connect(claimed);
		expect((await call(tool, args)).isError).toBe(true);
		expect((await call(tool, { ...args, agent: "Claude" })).isError).toBe(true);
		expect(stub.claimConversation).not.toHaveBeenCalled();
		expect(fn()).not.toHaveBeenCalled();
	});

	it("is refused for a direct send with full access too", async () => {
		const args = { ...mail, originalEmailId: "e", agent: "Support desk" };
		const full = await connect(held, "full");
		expect((await full.call("send_reply", args)).isError).toBe(true);
		expect(lib.toolSendReply).not.toHaveBeenCalled();
		const free = await connect(claimed, "full");
		expect((await free.call("send_reply", args)).isError).toBe(false);
		expect(free.stub.recordAgentAction).toHaveBeenCalledWith(expect.objectContaining({ actor: "Support desk", action: "send" }));
	});

	it("claims nothing for a new email", async () => {
		const { call, stub } = await connect(held);
		expect((await call("create_draft", { ...mail, agent: "Support desk" })).isError).toBe(false);
		expect(stub.claimConversation).not.toHaveBeenCalled();
	});
});

describe("claim_conversation", () => {
	it("claims, releases and reports who has it", async () => {
		const free = await connect(claimed);
		expect(JSON.parse((await free.call("claim_conversation", { threadId: "t", agent: "Support desk" })).text)).toEqual(claimed);
		await free.call("claim_conversation", { threadId: "t", agent: "Support desk", release: true });
		expect(free.stub.releaseClaim).toHaveBeenCalledWith("t", "Support desk");
		expect(free.stub.claimConversation).toHaveBeenCalledTimes(1);

		const taken = await connect({ ...held, until: null });
		const res = await taken.call("claim_conversation", { threadId: "t", agent: "Support desk" });
		expect(res.isError).toBe(true);
		expect(res.text).toContain("waiting for a person to approve");
	});
});
