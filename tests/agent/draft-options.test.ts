// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

/** What the assistant is told and allowed to do when it drafts an answer. */

import { beforeEach, describe, expect, it, vi } from "vitest";

const generateText = vi.fn();
const createEmail = vi.fn();
const getClaim = vi.fn();

vi.mock("@cloudflare/ai-chat", () => ({
	AIChatAgent: class {
		env = {};
		messages: unknown[] = [];
		persistMessages = vi.fn(async () => {});
	},
}));
vi.mock("ai", () => ({
	convertToModelMessages: vi.fn(async (m: unknown) => m),
	generateText: (...a: unknown[]) => generateText(...a),
	stepCountIs: vi.fn(),
	streamText: vi.fn(),
}));
vi.mock("workers-ai-provider", () => ({ createWorkersAI: () => () => ({}) }));
vi.mock("../../workers/lib/ai", () => ({ isPromptInjection: async () => false, verifyDraft: async (_: unknown, b: string) => b }));
vi.mock("../../workers/lib/voice", () => ({ writingSamples: async () => ["Hey, ta. schmug"], voicePrompt: (s: string[]) => `VOICE ${s}` }));
vi.mock("../../workers/lib/email-helpers", async (original) => ({
	...(await original<object>()),
	getMailboxStub: () => ({
		getEmail: async () => ({ id: "e1", thread_id: "t1", sender: "x@y.test", date: "2026-12-01", body: "Can you pay $400?" }),
		getClaim,
		getEmails: async () => [],
		createEmail,
		recordAgentAction: async () => {},
	}),
}));
vi.mock("../../workers/lib/mailbox-settings", () => ({ resolveMailboxSettings: async () => ({ agentModel: "@cf/deepseek-ai/deepseek-v4.1-flash-1214" }) }));

const mail = { mailboxId: "a@x.test", emailId: "e1", sender: "x@y.test", subject: "Video", threadId: "t1" };
const run = async (extra = {}) => {
	const { EmailAgent } = await import("../../workers/agent/index");
	await new (EmailAgent as any)().handleNewEmail({ ...mail, ...extra });
	return generateText.mock.calls[0][0];
};

describe("drafting an answer", () => {
	beforeEach(() => {
		vi.clearAllMocks();
		getClaim.mockResolvedValue(null);
		generateText.mockResolvedValue({ text: "", steps: [{ toolCalls: [{ toolName: "offer_replies" }] }] });
	});

	it("writes like the owner and saves the answers as one draft to the sender", async () => {
		const call = await run();
		expect(call.system).toContain("VOICE Hey, ta. schmug");
		const options = [{ label: "Pay", body: "Hey,\n\nDeal." }, { label: "Pass", body: "Hey,\n\nNo thanks." }];
		await call.tools.offer_replies.execute({ question: "Pay $400?", options });
		expect(createEmail).toHaveBeenCalledTimes(1);
		const [folder, draft] = createEmail.mock.calls[0];
		expect(folder).toBe("draft");
		expect(draft).toMatchObject({ recipient: "x@y.test", subject: "Re: Video", in_reply_to: "e1", created_by: "agent", drafted_by: "PhishSOC assistant on deepseek-v4.1-flash-1214" });
		expect(draft.body).toContain("Deal.");
		expect(JSON.parse(draft.draft_options)).toEqual({ question: "Pay $400?", options });
	});

	it("leaves a claimed conversation alone unless a person asks", async () => {
		getClaim.mockResolvedValue({ agent: "Support desk", expires_at: null });
		const { EmailAgent } = await import("../../workers/agent/index");
		const agent = new (EmailAgent as any)();
		await agent.handleNewEmail(mail);
		expect(generateText).not.toHaveBeenCalled();
		await agent.handleNewEmail({ ...mail, requested: true });
		expect(generateText).toHaveBeenCalledTimes(1);
	});

	it("changes a draft the way the owner asks, without offering a choice", async () => {
		const call = await run({ instruction: "Shorter", draft: "Hey, a long one" });
		expect(call.tools.offer_replies).toBeUndefined();
		expect(call.messages[0].content).toContain("Hey, a long one");
		expect(call.messages[0].content).toContain("The owner asks for this: Shorter");
	});
});
