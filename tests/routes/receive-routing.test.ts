// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

/** Where receiveEmail puts a message: its conversation, its folder, and whether a draft is started. */

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { Email } from "postal-mime";
import type { MailboxInbound } from "../../workers/providers/types";
import type { Env } from "../../workers/types";

vi.mock("../../workers/lib/mailbox-settings", () => ({
	resolveMailboxSettings: vi.fn(),
	stripDefaultEqual: <T>(x: T) => x,
	YaraMailScannerSettings: { parse: (x: unknown) => x },
}));

vi.mock("../../workers/security", () => ({
	runSecurityPipeline: vi.fn(),
}));

vi.mock("../../workers/dmarc/ingest", () => ({
	isDmarcReport: vi.fn().mockReturnValue(false),
	ingestDmarcReport: vi.fn(),
	isDmarcRuf: vi.fn().mockReturnValue(false),
	ingestDmarcRuf: vi.fn(),
}));

vi.mock("../../workers/tlsrpt/ingest", () => ({
	isTlsRptReport: vi.fn().mockReturnValue(false),
	ingestTlsRptReport: vi.fn(),
}));

vi.mock("../../workers/intel/deep-scan", () => ({
	runDeepScan: vi.fn().mockResolvedValue({ added_score: 0, final_action: "allow", reasons: [] }),
}));

vi.mock("../../workers/security/yaramail-signal", () => ({
	fireYaraScan: vi.fn().mockResolvedValue(undefined),
}));

import { receiveEmail } from "../../workers/index";
import { resolveMailboxSettings } from "../../workers/lib/mailbox-settings";
import { runSecurityPipeline } from "../../workers/security";

const mockedResolve = vi.mocked(resolveMailboxSettings);
const mockedPipeline = vi.mocked(runSecurityPipeline);

const MAILBOX_ID = "inbox@example.com";

type Opts = {
	email?: Partial<Record<keyof Email, unknown>>;
	/** Conversation holding a referenced message, or one we sent. */
	byReference?: string | null;
	bySentMail?: string | null;
	known?: boolean;
	label?: string;
	confidence?: number;
	action?: string;
	security?: Record<string, unknown>;
	providerMessageId?: string;
	lookupFails?: boolean;
	/** What the model says the sender wants. */
	wants?: string;
};

async function receive(o: Opts) {
	const agentFetch = vi.fn().mockResolvedValue(new Response("ok"));
	const stub = {
		createEmail: vi.fn().mockResolvedValue(undefined),
		moveEmail: vi.fn().mockResolvedValue(true),
		detachEmailFromThread: vi.fn().mockResolvedValue(undefined),
		findThreadBySubject: vi.fn().mockResolvedValue(null),
		findThreadForReferences: vi.fn(async () => {
			if (o.lookupFails) throw new Error("down");
			return o.byReference ?? null;
		}),
		findSentThreadForReply: vi.fn().mockResolvedValue(o.bySentMail ?? null),
		isKnownContact: vi.fn().mockResolvedValue(o.known ?? false),
		recordPipelineRunStart: vi.fn().mockResolvedValue(undefined),
		recordPipelineRunComplete: vi.fn().mockResolvedValue(undefined),
		notifyNewEmail: vi.fn().mockResolvedValue(undefined),
		setIntent: vi.fn().mockResolvedValue(undefined),
	};
	const choice = o.wants ?? "personal";
	const pending: Promise<unknown>[] = [];
	const env = {
		AI: { run: vi.fn().mockResolvedValue({ answers: { label: { choice, probabilities: { [choice]: 0.9 } } } }) },
		BUCKET: { head: vi.fn().mockResolvedValue({}), put: vi.fn(), get: vi.fn().mockResolvedValue(null) },
		MAILBOX: { idFromName: vi.fn(), get: vi.fn().mockReturnValue(stub) },
		EMAIL_AGENT: { idFromName: vi.fn(), get: vi.fn().mockReturnValue({ fetch: agentFetch }) },
	} as unknown as Env;
	mockedResolve.mockResolvedValue({
		security: {
			enabled: true,
			ruf_ingestion: { enabled: false },
			thresholds: {},
			trusted_authserv_ids: ["mx.example"],
			spam_folder_min_confidence: 0.9,
			learning_mode: false,
			...o.security,
		},
		autoDraft: { enabled: true },
	} as unknown as Awaited<ReturnType<typeof resolveMailboxSettings>>);
	mockedPipeline.mockResolvedValue({
		verdict: {
			action: o.action ?? "allow",
			score: 14,
			signals: [],
			explanation: "",
			classification: { label: o.label ?? "safe", confidence: o.confidence ?? 0.9, reasoning: "" },
		},
		skipped: false,
	} as never);
	const parsedEmail = {
		subject: "Re: Press kit",
		from: { address: "dana@news.test", name: "Dana" },
		to: [{ address: MAILBOX_ID, name: "" }],
		headers: [],
		attachments: [],
		...o.email,
	} as unknown as Email;
	const inbound = {
		kind: "mailbox", rawEmail: new ArrayBuffer(0), parsedEmail, mailboxId: MAILBOX_ID, providerMessageId: o.providerMessageId,
	} as MailboxInbound;
	await receiveEmail(inbound, env, { waitUntil: (p: Promise<unknown>) => pending.push(p) } as unknown as ExecutionContext);
	await Promise.allSettled(pending);
	return { stub, stored: stub.createEmail.mock.calls[0][1] as { thread_id: string }, drafts: agentFetch.mock.calls.length };
}

const reply = { inReplyTo: "<sent@example.com>", references: "<first@x> <sent@example.com>" };
const trusted = [{ key: "Authentication-Results", value: "mx.example; dmarc=pass" }];

describe("receiveEmail routing", () => {
	beforeEach(() => vi.clearAllMocks());
	afterEach(() => vi.restoreAllMocks());

	it("adds a reply to the conversation it answers", async () => {
		const { stub, stored } = await receive({ email: reply, byReference: "conv" });
		expect(stub.findThreadForReferences).toHaveBeenCalledWith("sent@example.com", ["first@x", "sent@example.com"]);
		expect(stored.thread_id).toBe("conv");
		expect(stub.findSentThreadForReply).not.toHaveBeenCalled();
	});

	it("falls back to sent mail by subject only for an authenticated sender", async () => {
		const ok = await receive({ email: { ...reply, headers: trusted }, bySentMail: "conv" });
		expect(ok.stored.thread_id).toBe("conv");
		const spoofed = await receive({ email: reply, bySentMail: "conv" });
		expect(spoofed.stub.findSentThreadForReply).not.toHaveBeenCalled();
		expect(spoofed.stored.thread_id).toBe("first@x");
	});

	it("still delivers when the lookup fails", async () => {
		vi.spyOn(console, "error").mockImplementation(() => {});
		expect((await receive({ email: reply, lookupFails: true })).stored.thread_id).toBe("first@x");
	});

	it("takes quarantined mail back out of the conversation", async () => {
		const { stub } = await receive({ email: reply, byReference: "conv", action: "quarantine" });
		expect(stub.moveEmail).toHaveBeenCalledWith(expect.any(String), "quarantine");
		expect(stub.detachEmailFromThread).toHaveBeenCalled();
	});

	it("files confident spam in Spam, says so to clients, and starts no draft", async () => {
		const { stub, drafts } = await receive({ label: "spam", confidence: 0.93 });
		expect(stub.moveEmail).toHaveBeenCalledWith(expect.any(String), "spam");
		expect(stub.notifyNewEmail).toHaveBeenCalledWith(expect.any(String), "spam");
		expect(drafts).toBe(0);
	});

	it.each<[string, Opts]>([
		["unsure spam", { confidence: 0.55 }],
		["a known contact", { known: true }],
		["a mailbox with it off", { security: { spam_folder_min_confidence: null } }],
		["sidecar mail", { providerMessageId: "g1" }],
	])("leaves %s in the Inbox", async (_name, o) => {
		const { stub } = await receive({ label: "spam", confidence: 0.95, ...o });
		expect(stub.moveEmail).not.toHaveBeenCalled();
		expect(stub.notifyNewEmail).toHaveBeenCalledWith(expect.any(String), "inbox");
	});

	it("drafts an answer for a person, not for a newsletter", async () => {
		expect((await receive({})).drafts).toBe(1);
		expect((await receive({ email: { headers: [{ key: "list-unsubscribe", value: "<https://x>" }] } })).drafts).toBe(0);
	});
});

describe("receiveEmail sorting by what the sender wants", () => {
	beforeEach(() => vi.clearAllMocks());

	it("labels Inbox mail and moves nothing", async () => {
		const { stub } = await receive({ wants: "pitch" });
		expect(stub.setIntent).toHaveBeenCalledWith(expect.any(String), "pitch");
		expect(stub.moveEmail).not.toHaveBeenCalled();
	});

	it("never calls an answer to our own mail a pitch, and drafts for it", async () => {
		const { stub, drafts } = await receive({ email: reply, byReference: "conv", known: true, wants: "pitch", label: "spam", confidence: 0.5 });
		expect(stub.setIntent).toHaveBeenCalledWith(expect.any(String), "personal");
		expect(drafts).toBe(1);
	});

	it("still sees a pitch when someone answers their own earlier mail", async () => {
		const { stub, drafts } = await receive({ email: reply, byReference: "conv", known: false, wants: "pitch", label: "spam", confidence: 0.5 });
		expect(stub.setIntent).toHaveBeenCalledWith(expect.any(String), "pitch");
		expect(drafts).toBe(0);
	});

	it.each([
		["quarantined mail", { action: "quarantine" }],
		["mail filed as spam", { label: "spam", confidence: 0.95 }],
		["mail that lives at another provider", { providerMessageId: "g1" }],
	])("leaves out %s", async (_, o) => {
		expect((await receive(o)).stub.setIntent).not.toHaveBeenCalled();
	});
});
