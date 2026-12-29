// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

/**
 * Plain-text previews for mail lists. The first characters of an HTML body are
 * usually styles, so the preview is worked out from the text and kept in
 * `emails.snippet`. Rows from before that column are filled when first listed.
 */

import type { SqlLike } from "./catchall-intel";
import { htmlToPlainText } from "../../shared/html-text";

export const SNIPPET_CHARS = 200;
/** Enough to get past the styles at the top of a newsletter. */
const BODY_CHARS = 100_000;

/** Invisible padding that newsletters put after their preheader. */
const INVISIBLE = /[\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff]/g;

/** A preview is optional, so this never throws. */
export function plainSnippet(body: string | null | undefined): string {
	if (!body) return "";
	try {
		const text = htmlToPlainText(body.slice(0, BODY_CHARS)).replace(INVISIBLE, "").replace(/\s+/g, " ").trim();
		return text.slice(0, SNIPPET_CHARS);
	} catch (e) {
		console.error("snippet failed:", (e as Error).message);
		return "";
	}
}

/** Fill in missing snippets on listed rows, and save them for the next list. */
export function _withSnippets<T extends { id: string; snippet: string | null }>(sql: SqlLike, rows: T[]): T[] {
	return rows.map((row) => {
		if (row.snippet !== null) return row;
		const body = [
			...sql.exec<{ body: string | null }>(`SELECT SUBSTR(body, 1, ${BODY_CHARS}) AS body FROM emails WHERE id = ?1`, row.id),
		][0]?.body;
		const snippet = plainSnippet(body);
		sql.exec(`UPDATE emails SET snippet = ?2 WHERE id = ?1`, row.id, snippet);
		return { ...row, snippet };
	});
}
