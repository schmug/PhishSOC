// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

/** Small rules for received mail: spam filing, auto-draft, Message-IDs, retired models. */

import { describe, expect, it, vi } from "vitest";
import { DEFAULT_AGENT_MODEL, TEXT_MODELS, SecuritySettings, liveAgentModel } from "../../shared/mailbox-settings";
import { agentErrorMessage } from "../../workers/lib/agent-errors";
import { skipsAutoDraft } from "../../workers/lib/auto-draft";
import { resolveMailboxSettings } from "../../workers/lib/mailbox-settings";
import { assignedMessageId, saveAssignedMessageId } from "../../workers/lib/message-id";
import { goesToSpam } from "../../workers/security/spam-routing";

type Verdict = NonNullable<Parameters<typeof goesToSpam>[0]>;
const verdict = (label: string, confidence: number, over: Partial<Verdict> = {}) =>
	({ action: "allow", classification: { label, confidence, reasoning: "" }, ...over }) as Verdict;

describe("goesToSpam (#736)", () => {
	const opts = { minConfidence: 0.9, learningMode: false, knownContact: false };

	it("files confident spam, at the threshold too", () => {
		expect(goesToSpam(verdict("spam", 0.93), opts)).toBe(true);
		expect(goesToSpam(verdict("spam", 0.9, { action: "tag" }), opts)).toBe(true);
	});

	it.each([
		["less certain spam", verdict("spam", 0.55), opts],
		["another label", verdict("phishing", 0.99), opts],
		["quarantined mail", verdict("spam", 0.99, { action: "quarantine" }), opts],
		["blocked mail", verdict("spam", 0.99, { action: "block" }), opts],
		["allowlisted senders", verdict("spam", 0.99, { triage: "hard_allow" }), opts],
		["people we wrote to", verdict("spam", 0.99), { ...opts, knownContact: true }],
		["learning mode", verdict("spam", 0.99), { ...opts, learningMode: true }],
		["mailboxes with it off", verdict("spam", 0.99), { ...opts, minConfidence: null }],
	])("leaves %s where it is", (_name, v, o) => {
		expect(goesToSpam(v, o)).toBe(false);
	});

	it("resolves to 0.9 when unset, and keeps an explicit off", async () => {
		const resolve = async (security: unknown) => {
			const blob = { json: async () => ({ security }) };
			const env = { BUCKET: { get: async (k: string) => (k.startsWith("mailboxes/") ? blob : null) } };
			return (await resolveMailboxSettings(env as never, "a@x.test")).security.spam_folder_min_confidence;
		};
		expect(await resolve({ enabled: true })).toBe(0.9);
		expect(await resolve({ enabled: true, spam_folder_min_confidence: null })).toBeNull();
		expect(SecuritySettings.safeParse({ spam_folder_min_confidence: 1.2 }).success).toBe(false);
	});
});

describe("skipsAutoDraft", () => {
	const mail = (sender: string, key?: string, value = "") => ({ sender, headers: key ? [{ key, value }] : [] });

	it.each([
		mail("no-reply@x.test"),
		mail("noreply+abc@x.test"),
		mail("notifications@x.test"),
		mail("dana@x.test", "list-unsubscribe", "<https://x.test/u>"),
		mail("dana@x.test", "Precedence", "bulk"),
		mail("dana@x.test", "auto-submitted", "auto-replied"),
		{ ...mail("dana@x.test"), label: "spam" },
	])("skips %o", (m) => expect(skipsAutoDraft(m)).toBe(true));

	it.each([mail("dana@x.test"), mail("alertsmith@x.test"), mail("dana@x.test", "auto-submitted", "no"), { sender: undefined, headers: undefined }])(
		"drafts for %o",
		(m) => expect(skipsAutoDraft(m)).toBe(false),
	);
});

describe("assigned Message-IDs", () => {
	it("reads the id the email service returns, and nothing else", () => {
		expect(assignedMessageId("<abc@x.test>")).toBe("abc@x.test");
		for (const v of ["0101018f-queue-id", "", undefined, "<a@b> <c@d>"]) expect(assignedMessageId(v)).toBeNull();
	});

	it("never throws, since the email is already out", async () => {
		vi.spyOn(console, "error").mockImplementationOnce(() => {});
		const setSentMessageId = vi.fn(async () => {
			throw new Error("gone");
		});
		await saveAssignedMessageId({ setSentMessageId }, "e1", { messageId: "<abc@x.test>" });
		expect(setSentMessageId).toHaveBeenCalledWith("e1", "abc@x.test");
	});
});

describe("agent model", () => {
	it("treats a retired model as unset", () => {
		expect(liveAgentModel("@cf/moonshotai/kimi-k2.5")).toBeUndefined();
		expect(liveAgentModel("@cf/zai-org/glm-5.3")).toBe("@cf/zai-org/glm-5.3");
		expect(liveAgentModel(DEFAULT_AGENT_MODEL)).toBe(DEFAULT_AGENT_MODEL);
		expect(TEXT_MODELS[0]).toBe(DEFAULT_AGENT_MODEL);
	});

	it("says when the model is gone", () => {
		expect(agentErrorMessage(new Error("410: Model has been deprecated"), "@cf/x")).toContain("no longer available");
		expect(agentErrorMessage(new Error("boom"), "@cf/x")).not.toContain("boom");
	});
});
