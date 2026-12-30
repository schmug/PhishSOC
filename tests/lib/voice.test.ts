// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

import { afterEach, describe, expect, it, vi } from "vitest";
import { parseDraftOptions, replyText, splitQuote } from "../../shared/draft";
import { resolveAuthor } from "../../workers/lib/send-risk-draft";
import { accessKey, sampleText, voicePrompt, writingSamples } from "../../workers/lib/voice";

const typed = (n: number, who: string) => ({
	date: `2026-12-${String(n).padStart(2, "0")}`,
	body: `<div>Hey, this is ${who} number ${n}.<br>schmug</div><br><blockquote>On Monday, x@y.test wrote:<br>SECRET</blockquote>`,
});

function setup(sent: Record<string, ReturnType<typeof typed>[]>, acls: Record<string, unknown> = {}) {
	const store: Record<string, unknown> = {};
	for (const id of Object.keys(sent)) store[`mailboxes/${id}.json`] = {};
	for (const [id, acl] of Object.entries(acls)) store[`mailboxes-acl/${id}.json`] = acl;
	return {
		BUCKET: {
			get: async (k: string) => (store[k] ? { json: async () => store[k] } : null),
			list: async ({ prefix }: { prefix: string }) => ({
				objects: Object.keys(store).filter((k) => k.startsWith(prefix)).map((key) => ({ key })),
			}),
		},
		MAILBOX: { idFromName: (n: string) => n, get: (id: string) => ({ getTypedMail: async () => sent[id] }) },
	} as never;
}

describe("writing samples", () => {
	afterEach(() => vi.restoreAllMocks());

	it("keeps what was typed and drops the quoted mail", () => {
		expect(sampleText(typed(1, "me").body)).toBe("Hey, this is me number 1.\nschmug");
		expect(sampleText("Sounds good, talk to you soon!\n\nOn Mon, 1 Dec 2026, x@y.test wrote:\nSECRET")).toBe(
			"Sounds good, talk to you soon!",
		);
		expect(sampleText("<p>ok</p>")).toBeNull();
	});

	it("borrows only from mailboxes on the domain that the same people can open", async () => {
		const only = (who: string) => ({ owner: who, members: [who] });
		const env = setup(
			{
				"a@x.test": [typed(1, "a")],
				"b@x.test": [typed(2, "b")],
				"private@x.test": [typed(3, "private")],
				"c@other.test": [typed(4, "other")],
			},
			{ "a@x.test": only("me@x.test"), "b@x.test": only("ME@x.test"), "private@x.test": only("bob@x.test") },
		);
		const text = (await writingSamples(env, "a@x.test")).join("\n");
		expect(text).toContain("a number 1");
		expect(text).toContain("b number 2");
		expect(text).not.toMatch(/private|other|SECRET/);
	});

	it("doesn't look elsewhere when the mailbox has enough, and never throws", async () => {
		const own = Array.from({ length: 8 }, (_, i) => typed(i + 1, "a"));
		const env = setup({ "a@x.test": own, "b@x.test": [typed(20, "b")] });
		const samples = await writingSamples(env, "a@x.test");
		expect(samples).toHaveLength(6);
		expect(samples[0]).toContain("number 8");
		expect(samples.join()).not.toContain("is b");
		vi.spyOn(console, "error").mockImplementation(() => {});
		expect(await writingSamples({} as never, "a@x.test")).toEqual([]);
	});

	it("tells an open mailbox from a restricted one", () => {
		expect(accessKey(null)).not.toBe(accessKey({ owner: "a", members: [] }));
		expect(accessKey({ owner: "a", members: ["a", "b"] })).toBe(accessKey({ owner: "b", members: ["B", "a"] }));
		expect(accessKey({ owner: "a", members: ["a"], groups: ["it"] })).not.toBe(accessKey({ owner: "a", members: ["a"] }));
	});

	it("adds nothing to the prompt without examples", () => {
		expect(voicePrompt([])).toBe("");
		expect(voicePrompt(["Hey"])).toContain("<example>\nHey\n</example>");
	});
});

describe("drafts", () => {
	it("splits a reply from its quote and puts it back together", () => {
		const html = "<div>Hi<br>there</div><br><blockquote>On Monday</blockquote>";
		const { reply, quote } = splitQuote(html);
		expect(reply + quote).toBe(html);
		expect(replyText(html)).toBe("Hi\nthere");
		expect(splitQuote("plain")).toEqual({ reply: "plain", quote: "" });
	});

	it("reads stored answers and ignores anything else", () => {
		const good = { question: "Pay?", options: [{ label: "Yes", body: "Yes" }, { label: "No", body: "No" }] };
		expect(parseDraftOptions(JSON.stringify(good))).toEqual(good);
		for (const bad of [null, "", "{", JSON.stringify({ ...good, options: good.options.slice(1) })]) {
			expect(parseDraftOptions(bad)).toBeNull();
		}
	});

	it("credits a draft sent unchanged to the assistant and an edited one to the person", async () => {
		const options = JSON.stringify({ question: "Pay?", options: [{ label: "Yes", body: "Hi,\n\nYes." }, { label: "No", body: "Hi,\n\nNo." }] });
		const row = { created_by: "agent", drafted_by: "Support desk", body: "<div>Hi,<br><br>Yes.</div><br><blockquote>q</blockquote>", draft_options: options };
		const stub = { getEmail: async (id: string) => (id === "d" ? row : null) };
		// The name stays when a person edits the draft.
		const by = (created_by: string) => ({ created_by, drafted_by: "Support desk" });
		expect(await resolveAuthor(stub, "d", "<p>Hi,</p><p>Yes.</p><blockquote>q</blockquote>")).toEqual(by("agent"));
		expect(await resolveAuthor(stub, "d", "<div>Hi,<br><br>No.</div>")).toEqual(by("agent"));
		expect(await resolveAuthor(stub, "d", "<div>Hey,<br><br>No.</div>")).toEqual(by("user"));
		expect(await resolveAuthor(stub, undefined, "x")).toEqual({ created_by: "user", drafted_by: null });
		expect(await resolveAuthor(stub, "gone", "x")).toEqual({ created_by: "user", drafted_by: null });
	});
});
