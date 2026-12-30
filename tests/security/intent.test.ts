// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

import { describe, expect, it, vi } from "vitest";
import { classifyIntent, INTENT_MODEL, settleIntent } from "../../workers/security/intent";

const mail = { subject: "Hi", sender: "a@x.test", bodyHtml: "<p>Hello</p>", automatic: false, answersUs: false };
const ai = (choice: string, p = 0.9) => {
	const run = vi.fn().mockResolvedValue({ answers: { label: { choice, probabilities: { [choice]: p } } } });
	return { ai: { run } as unknown as Ai, run };
};

describe("classifyIntent", () => {
	it("asks Cloudflare's own model and keeps its answer", async () => {
		const { ai: a, run } = ai("key_request");
		expect(await classifyIntent(a, mail)).toEqual({ intent: "key_request", confidence: 0.9 });
		expect(run.mock.calls[0][0]).toBe(INTENT_MODEL);
		expect(run.mock.calls[0][2]).toBeUndefined();
	});

	it("doesn't ask about mail that a machine sent", async () => {
		const { ai: a, run } = ai("help");
		expect((await classifyIntent(a, { ...mail, automatic: true })).intent).toBe("notice");
		expect(run).not.toHaveBeenCalled();
	});

	it("takes the sender for a person when the model fails or makes up a category", async () => {
		vi.spyOn(console, "error").mockImplementation(() => {});
		const down = { run: vi.fn().mockRejectedValue(new Error("down")) } as unknown as Ai;
		expect((await classifyIntent(down, mail)).intent).toBe("personal");
		expect((await classifyIntent(ai("vip").ai, mail)).intent).toBe("personal");
	});
});

describe("settleIntent", () => {
	it.each([
		["a sure pitch stays one", "pitch", 0.6, false, "pitch"],
		["an unsure pitch counts as a person", "pitch", 0.49, false, "personal"],
		["an unsure notice counts as a person", "notice", 0.4, false, "personal"],
		["someone who answers us isn't pitching", "pitch", 0.95, true, "personal"],
		["an unsure player stays a player", "help", 0.3, false, "help"],
	] as const)("%s", (_, intent, confidence, answersUs, want) => {
		expect(settleIntent({ intent, confidence }, answersUs).intent).toBe(want);
	});
});
