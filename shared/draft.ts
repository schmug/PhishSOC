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
