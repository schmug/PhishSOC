// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

/**
 * Resolve outbound send-risk provenance from a draft row (#266).
 * Callers pass `draft_id` on send/preflight; we read `created_by` from the
 * DO so clients cannot spoof agent-authored tier bumps.
 */

import { draftAuthorName, parseDraftOptions, replyText } from "../../shared/draft";

export type SendCreatedBy = "agent" | "user";

type DraftRow = { created_by?: string | null; drafted_by?: string | null; body?: string | null; draft_options?: string | null } | null;

export async function resolveCreatedByFromDraft(
	stub: { getEmail(id: string): Promise<DraftRow> },
	draftId?: string,
): Promise<SendCreatedBy | undefined> {
	if (!draftId) return undefined;
	const row = await stub.getEmail(draftId);
	if (!row) return undefined;
	return row.created_by === "agent" ? "agent" : "user";
}

/**
 * Who wrote the text of a mail that a person sends: "agent" when it is an
 * assistant's draft, or one of its answers, sent unchanged. The assistant
 * learns the owner's style from the rest (voice.ts). Not used for send risk.
 * `drafted_by` names the AI whose draft it started from, edited or not.
 */
export async function resolveAuthor(
	stub: { getEmail(id: string): Promise<DraftRow> },
	draftId: string | undefined,
	body: string,
): Promise<{ created_by: SendCreatedBy; drafted_by: string | null }> {
	const draft = draftId ? await stub.getEmail(draftId) : null;
	const drafted_by = draft ? draftAuthorName(draft) : null;
	if (draft?.created_by !== "agent") return { created_by: "user", drafted_by };
	const plain = (text: string) => text.replace(/\s+/g, "");
	const offered = [replyText(draft.body ?? ""), ...(parseDraftOptions(draft.draft_options)?.options.map((o) => o.body) ?? [])];
	const unchanged = offered.some((o) => plain(o) === plain(replyText(body)));
	return { created_by: unchanged ? "agent" : "user", drafted_by };
}
