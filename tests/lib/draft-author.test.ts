// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

/** Which AI wrote a draft or a sent mail, in words. */

import { describe, expect, it } from "vitest";
import { aiAuthor, assistantAuthor, draftAuthorName, draftedByText, shortAiAuthor } from "../../shared/draft";

describe("who drafted a mail", () => {
	it("names the agent, and says when a person changed the text", () => {
		expect(draftedByText({ created_by: "agent", drafted_by: "Support desk" })).toBe("Drafted by Support desk (AI)");
		expect(draftedByText({ created_by: "user", drafted_by: "Support desk" })).toBe("Drafted by Support desk (AI), edited by a person");
	});

	it("names the built-in assistant with its model, and without it on older drafts", () => {
		const drafted_by = assistantAuthor("@cf/deepseek-ai/deepseek-v4.1-flash-1214");
		expect(aiAuthor({ created_by: "agent", drafted_by })).toBe("PhishSOC assistant on deepseek-v4.1-flash-1214 (AI)");
		expect(shortAiAuthor({ drafted_by })).toBe("PhishSOC assistant (AI)");
		expect(shortAiAuthor({ drafted_by: "Support desk" })).toBe("Support desk (AI)");
		expect(aiAuthor({ created_by: "agent", drafted_by: "Assistant" })).toBe("PhishSOC assistant (AI)");
	});

	it("still says AI when the name was never kept, also after an edit", () => {
		const old = { created_by: "agent", drafted_by: null };
		expect(draftedByText(old)).toBe("Drafted by an AI, name not recorded");
		expect(draftedByText({ created_by: "user", drafted_by: draftAuthorName(old) })).toBe(
			"Drafted by an AI, name not recorded, edited by a person",
		);
	});

	it("says nothing about a person's own mail or received mail", () => {
		expect(draftedByText({ created_by: "user", drafted_by: null })).toBeNull();
		expect(draftedByText({})).toBeNull();
	});
});
