// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

/**
 * Threaded (conversation-grouped) folder listing for non-draft folders,
 * extracted from MailboxDO.getThreadedEmails so node:sqlite tests can drive it
 * (test/durableObject/threaded-emails.test.ts).
 *
 * `before` is the unified-inbox keyset cursor (GET /api/v1/inbox,
 * workers/lib/unified-inbox.ts): only conversations whose latest in-folder
 * message sorts strictly after {date, id} in (date DESC, id DESC) order.
 * OFFSET is ignored when `before` is set.
 */

import { draftAuthorName } from "../../shared/draft";
import type { SqlLike } from "./catchall-intel";
import { _withSnippets } from "./snippets";

/**
 * SQL expression to normalize email subjects by stripping common
 * reply/forward prefixes (Re:, Fwd:, FW:, AW:, WG:, Réf:, SV:).
 * Used for conversation grouping. Hardcoded to the `subject` column.
 */
const NORMALIZED_SUBJECT_SQL = `LOWER(TRIM(
	REPLACE(REPLACE(REPLACE(REPLACE(REPLACE(REPLACE(REPLACE(
		LOWER(subject),
		'aw: ', ''), 'wg: ', ''), 'réf: ', ''), 'sv: ', ''),
		're: ', ''), 'fwd: ', ''), 'fw: ', '')
))`;

/** Maps each thread in `folder_emails` to its conversation. Shared so the list and its count agree. */
const CONVERSATIONS_CTE = `
		subject_groups AS (
			SELECT
				raw_thread_id,
				thread_id,
				CASE WHEN normalized_subject != '' THEN MIN(raw_thread_id) OVER (PARTITION BY normalized_subject)
					ELSE raw_thread_id END as subject_group
			FROM folder_emails
		),
		-- One row per thread, or joining on it counts a thread's messages twice.
		thread_to_conversation AS (
			SELECT
				raw_thread_id,
				CASE WHEN MAX(thread_id IS NOT NULL) THEN raw_thread_id ELSE MIN(subject_group) END as conversation_id
			FROM subject_groups
			GROUP BY raw_thread_id
		)`;

export type ThreadedCursor = { date: string; id: string };

export type ThreadedEmailRow = {
	id: string;
	subject: string | null;
	sender: string | null;
	recipient: string | null;
	date: string | null;
	read: boolean;
	starred: boolean;
	thread_id: string | null;
	folder_id: string;
	in_reply_to: string | null;
	email_references: string | null;
	security_verdict: string | null;
	security_score: number | null;
	snippet: string | null;
	intent: string | null;
	thread_count: number;
	thread_unread_count: number;
	participants: string;
	needs_reply: boolean;
	has_draft: boolean;
	/** The AI that wrote the newest draft. Null when a person did, or with no draft. */
	draft_author: string | null;
};

export function _getThreadedEmailsImpl(
	sql: SqlLike,
	q: { folder: string; limit: number; offset: number; before?: ThreadedCursor },
): ThreadedEmailRow[] {
	const result = sql.exec<Record<string, unknown>>(
		`WITH
		folder_emails AS (
			SELECT *,
				COALESCE(thread_id, id) as raw_thread_id,
				${NORMALIZED_SUBJECT_SQL} as normalized_subject
			FROM emails
			WHERE folder_id = (SELECT id FROM folders WHERE name = ?1 OR id = ?1 LIMIT 1)
		),
		${CONVERSATIONS_CTE},
		all_emails_with_conversation AS (
			SELECT
				e.*,
				COALESCE(tc.conversation_id, COALESCE(e.thread_id, e.id)) as conversation_id
			FROM emails e
			LEFT JOIN thread_to_conversation tc
				ON COALESCE(e.thread_id, e.id) = tc.raw_thread_id
		),
		conversation_stats AS (
			SELECT
				conversation_id,
				COUNT(*) as thread_count,
				SUM(CASE WHEN read = 0 THEN 1 ELSE 0 END) as thread_unread_count,
				SUM(CASE WHEN read = 1 THEN 1 ELSE 0 END) as thread_read_count,
				GROUP_CONCAT(DISTINCT sender) as participants,
				SUM(CASE WHEN folder_id = 'draft' THEN 1 ELSE 0 END) as has_draft,
				MAX(CASE WHEN folder_id = 'draft' THEN date || '|' || json_object('created_by', created_by, 'drafted_by', drafted_by) END) as newest_draft,
				SUM(CASE WHEN folder_id = 'sent' THEN 1 ELSE 0 END) as sent_count
			FROM all_emails_with_conversation
			WHERE conversation_id IN (
				SELECT DISTINCT conversation_id FROM all_emails_with_conversation
				WHERE folder_id = (SELECT id FROM folders WHERE name = ?1 OR id = ?1 LIMIT 1)
			)
			GROUP BY conversation_id
		),
		latest_message_per_conversation AS (
			SELECT
				conversation_id,
				folder_id,
				ROW_NUMBER() OVER (PARTITION BY conversation_id ORDER BY date DESC, id DESC) as rn
			FROM all_emails_with_conversation
		),
		latest_in_folder AS (
			SELECT
				fe.*,
				COALESCE(tc.conversation_id, fe.raw_thread_id) as conversation_id,
				ROW_NUMBER() OVER (
					PARTITION BY COALESCE(tc.conversation_id, fe.raw_thread_id)
					ORDER BY fe.date DESC, fe.id DESC
				) as rn
			FROM folder_emails fe
			LEFT JOIN thread_to_conversation tc
				ON fe.raw_thread_id = tc.raw_thread_id
		)
		SELECT
			lif.id, lif.subject, lif.sender, lif.recipient, lif.date,
			lif.read, lif.starred, lif.thread_id, lif.folder_id,
			lif.in_reply_to, lif.email_references,
			lif.security_verdict, lif.security_score, lif.snippet, lif.intent,
			cs.thread_count, cs.thread_unread_count, cs.participants,
			-- They answered us last. A first message we never answered isn't
			-- counted, or every newsletter would need a reply.
			CASE WHEN lmc.folder_id NOT IN ('sent', 'draft')
				AND cs.sent_count > 0
				AND cs.thread_read_count > 0
				THEN 1 ELSE 0 END as needs_reply,
			CASE WHEN cs.has_draft > 0 THEN 1 ELSE 0 END as has_draft,
			cs.newest_draft
		FROM latest_in_folder lif
		JOIN conversation_stats cs ON lif.conversation_id = cs.conversation_id
		LEFT JOIN latest_message_per_conversation lmc
			ON lmc.conversation_id = lif.conversation_id AND lmc.rn = 1
		WHERE lif.rn = 1
			AND (?4 IS NULL OR lif.date < ?4 OR (lif.date = ?4 AND lif.id < ?5))
		ORDER BY lif.date DESC, lif.id DESC
		LIMIT ?2 OFFSET ?3`,
		q.folder,
		q.limit,
		q.before ? 0 : q.offset,
		q.before?.date ?? null,
		q.before?.id ?? null,
	);

	return _withSnippets(sql, [...result] as any[]).map(({ newest_draft, ...row }: any) => ({
		...row,
		read: !!row.read,
		starred: !!row.starred,
		thread_count: row.thread_count || 1,
		thread_unread_count: row.thread_unread_count || 0,
		participants: row.participants || row.sender,
		needs_reply: !!row.needs_reply,
		has_draft: !!row.has_draft,
		draft_author: newest_draft ? draftAuthorName(JSON.parse(newest_draft.slice(newest_draft.indexOf("|") + 1))) : null,
	}));
}

/** Conversations in a non-draft folder, grouped like the list above. */
export function _countThreadedEmailsImpl(sql: SqlLike, folder: string): number {
	const row = [
		...sql.exec<{ total: number }>(
			`WITH
			folder_emails AS (
				SELECT
					COALESCE(thread_id, id) as raw_thread_id,
					thread_id,
					${NORMALIZED_SUBJECT_SQL} as normalized_subject
				FROM emails
				WHERE folder_id = (SELECT id FROM folders WHERE name = ?1 OR id = ?1 LIMIT 1)
			),
			${CONVERSATIONS_CTE}
			SELECT COUNT(DISTINCT conversation_id) as total FROM thread_to_conversation`,
			folder,
		),
	][0];
	return Number(row?.total ?? 0);
}
