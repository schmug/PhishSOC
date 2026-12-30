// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

/** Reply drafts: the answers to choose from, and the text without the quoted mail. */

import { z } from "zod";
import { htmlToPlainText } from "./html-text";

export const MAX_DRAFT_OPTIONS = 3;

export const DraftOptions = z.object({
	/** What only the owner can decide. */
	question: z.string(),
	options: z.array(z.object({ label: z.string(), body: z.string() })).min(2).max(MAX_DRAFT_OPTIONS),
});
export type DraftOptions = z.infer<typeof DraftOptions>;

/** The answers stored with a draft, or null when it has only one. */
export function parseDraftOptions(raw: string | null | undefined): DraftOptions | null {
	if (!raw) return null;
	try {
		return DraftOptions.safeParse(JSON.parse(raw)).data ?? null;
	} catch {
		return null;
	}
}

/** Split a reply from the mail quoted under it. */
export function splitQuote(html: string): { reply: string; quote: string } {
	const at = html.search(/<blockquote\b/i);
	if (at < 0) return { reply: html, quote: "" };
	const reply = html.slice(0, at).replace(/<br\s*\/?>\s*$/i, "");
	return { reply, quote: html.slice(reply.length) };
}

/** What the writer typed, as plain text. */
export function replyText(html: string): string {
	return htmlToPlainText(splitQuote(html).reply, { preserveLineBreaks: true }).trim();
}

/** What a person asks the assistant to draft. */
export const DraftRequest = z.object({
	emailId: z.string().min(1).max(200),
	/** How to change `draft`. */
	instruction: z.string().trim().min(1).max(500).optional(),
	draft: z.string().max(20_000).optional(),
});
export type DraftRequest = z.infer<typeof DraftRequest>;

/** The name the built-in assistant goes by in the agent log, and on drafts from before the model was kept. */
export const BUILT_IN_ASSISTANT = "Assistant";

/** What the built-in assistant signs its drafts with: "PhishSOC assistant on deepseek-v4.1-flash-1214". */
export function assistantAuthor(model: string): string {
	return `PhishSOC assistant on ${model.split("/").pop()}`;
}

/** Stored for a draft an AI wrote before names were kept. */
const UNNAMED_AI = "AI";

interface Authored {
	created_by?: string | null;
	drafted_by?: string | null;
}

/** The AI that wrote a draft, to store with what a person makes of it. Null when a person wrote it. */
export function draftAuthorName(row: Authored): string | null {
	return row.drafted_by || (row.created_by === "agent" ? UNNAMED_AI : null);
}

/** Which AI wrote a draft or a sent mail, for people to read. Null when a person did. */
export function aiAuthor(row: Authored): string | null {
	const name = draftAuthorName(row);
	if (!name) return null;
	if (name === BUILT_IN_ASSISTANT) return "PhishSOC assistant (AI)";
	return name === UNNAMED_AI ? "an AI, name not recorded" : `${name} (AI)`;
}

/** The same without the model, for a list row. */
export function shortAiAuthor(row: Authored): string | null {
	return aiAuthor(row)?.replace(/^(PhishSOC assistant) on .+ \(AI\)$/, "$1 (AI)") ?? null;
}

/** "Drafted by …", and whether a person changed it. Null when a person wrote it. */
export function draftedByText(row: Authored): string | null {
	const author = aiAuthor(row);
	if (!author) return null;
	return `Drafted by ${author}${row.created_by === "agent" ? "" : ", edited by a person"}`;
}
