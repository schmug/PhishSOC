// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

/**
 * Matching inbound mail to the conversation it belongs to. Pure
 * `_xImpl(sql, ...)` functions, tested against node:sqlite
 * (test/durableObject/threading.test.ts).
 */

import type { SqlLike } from "./catchall-intel";
import { Folders } from "../../shared/folders";
import { parseRecipientList } from "./recipient-graph";

/** References looked up per message. Mail clients keep the newest ones last. */
const MAX_REFERENCES = 50;

const SUBJECT_PREFIX = /^(?:(?:re|fwd?|fw|aw|wg|r[eé]f|sv)\s*:\s*)+/i;

function normalizeSubject(subject: string | null | undefined): string {
	return (subject ?? "").trim().replace(SUBJECT_PREFIX, "").trim().toLowerCase();
}

/**
 * The conversation holding the message a reply points at, or null when we have
 * none of them. In-Reply-To is tried first, then References from the newest
 * back. Mail in Quarantine or Spam never anchors a conversation.
 */
export function _findThreadForReferencesImpl(
	sql: SqlLike,
	inReplyTo: string | null,
	references: string[],
): string | null {
	const ids = [...new Set([inReplyTo, ...references.slice(-MAX_REFERENCES).reverse()])];
	for (const id of ids) {
		if (!id) continue;
		const row = [
			...sql.exec<{ thread: string }>(
				`SELECT COALESCE(thread_id, id) AS thread FROM emails
				 WHERE message_id = ?1 AND folder_id NOT IN (?2, ?3)
				 ORDER BY date LIMIT 1`,
				id,
				Folders.QUARANTINE,
				Folders.SPAM,
			),
		][0];
		if (row) return row.thread;
	}
	return null;
}

/**
 * The conversation of the newest message we sent to `sender` with the same
 * subject. Covers replies to mail sent before we stored the Message-ID the
 * email service assigns. Subjects are guessable, so the caller must have
 * checked that `sender` is authenticated.
 */
export function _findSentThreadForReplyImpl(
	sql: SqlLike,
	subject: string,
	sender: string,
	sinceIso: string,
): string | null {
	const wanted = normalizeSubject(subject);
	const from = sender.trim().toLowerCase();
	if (!wanted || !from) return null;
	const rows = sql.exec<{ thread: string; subject: string | null; recipient: string | null; cc: string | null }>(
		`SELECT COALESCE(thread_id, id) AS thread, subject, recipient, cc FROM emails
		 WHERE folder_id = ?1 AND date >= ?2
		 ORDER BY date DESC LIMIT 500`,
		Folders.SENT,
		sinceIso,
	);
	for (const row of rows) {
		if (normalizeSubject(row.subject) !== wanted) continue;
		if (parseRecipientList(row.recipient, row.cc).includes(from)) return row.thread;
	}
	return null;
}

/** Replace the Message-ID we generated for a Sent row with the assigned one. */
export function _setSentMessageIdImpl(sql: SqlLike, emailId: string, messageId: string): void {
	const row = [
		...sql.exec<{ message_id: string | null }>(
			`SELECT message_id FROM emails WHERE id = ?1 AND folder_id = ?2`,
			emailId,
			Folders.SENT,
		),
	][0];
	if (!row) return;
	sql.exec(
		`UPDATE emails SET message_id = ?2, raw_headers = REPLACE(raw_headers, ?3, ?4) WHERE id = ?1`,
		emailId,
		messageId,
		`<${row.message_id ?? ""}>`,
		`<${messageId}>`,
	);
}

/**
 * True when this mailbox has written to `address` before, or has sent a message
 * in `threadId`. A reply alone proves nothing: cold outreach often follows up
 * on its own earlier mail.
 */
export function _isKnownContactImpl(sql: SqlLike, address: string, threadId: string | null): boolean {
	const row = [
		...sql.exec<{ known: number }>(
			`SELECT EXISTS (SELECT 1 FROM recipient_graph WHERE address = ?1)
				OR EXISTS (SELECT 1 FROM emails WHERE thread_id = ?2 AND folder_id = ?3) AS known`,
			address.trim().toLowerCase(),
			threadId,
			Folders.SENT,
		),
	][0];
	return !!row?.known;
}
