// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

/**
 * Which agent is answering a conversation (migration 44), so two agents don't
 * both write to the same person. Agents are told apart by the name they give,
 * because every Claude task connects as the same client. That stops
 * accidents, not an agent that borrows another's name.
 *
 * Pure `_xImpl(sql, ...)` functions, like follow-ups.ts. Each runs without
 * awaiting, so when two agents ask at once only one gets the conversation.
 */

import { CLAIM_TTL_MS, type Claim, type ClaimResult, type FollowUpState } from "../../shared/follow-up";
import { Folders } from "../../shared/folders";
import type { SqlLike } from "./catchall-intel";
import { SEND_REQUEST_SENDING_TIMEOUT_MS } from "./send-requests";

export type ClaimTarget = { threadId: string } | { emailId: string };

/** Mail here is not part of a conversation that anyone should act on. */
const JUNK = `('${Folders.QUARANTINE}', '${Folders.SPAM}', '${Folders.TRASH}')`;

const sameAgent = (a: string, b: string) => a.toLowerCase() === b.toLowerCase();

function threadOf(sql: SqlLike, target: ClaimTarget): string | null {
	const byThread = "threadId" in target;
	const row = [
		...sql.exec<{ t: string }>(
			`SELECT COALESCE(NULLIF(thread_id, ''), id) AS t FROM emails
			 WHERE ${byThread ? "thread_id = ?1 OR (COALESCE(thread_id, '') = '' AND id = ?1)" : "id = ?1"} LIMIT 1`,
			byThread ? target.threadId : target.emailId,
		),
	][0];
	return row?.t ?? null;
}

/** The newest answer in this conversation that a person hasn't decided on, or that is going out now. */
function openRequest(sql: SqlLike, threadId: string, nowMs: number): { agent: string | null } | null {
	return (
		[
			...sql.exec<{ agent: string | null }>(
				`SELECT json_extract(message, '$.agent') AS agent FROM send_requests
				 WHERE ((status = 'sending' AND decided_at > ?3) OR (status = 'pending' AND expires_at > ?2))
					AND json_extract(message, '$.threadId') = ?1
				 ORDER BY created_at DESC LIMIT 1`,
				threadId,
				nowMs,
				nowMs - SEND_REQUEST_SENDING_TIMEOUT_MS,
			),
		][0] ?? null
	);
}

/** Who has the conversation. An answer that waits for approval counts before any claim, and doesn't expire with it. */
export function _getClaimImpl(sql: SqlLike, threadId: string, nowMs: number): Claim | null {
	const asked = openRequest(sql, threadId, nowMs)?.agent;
	if (asked) return { agent: asked, expires_at: null };
	return (
		[
			...sql.exec<Claim>(
				`SELECT agent, expires_at FROM conversation_claims WHERE thread_id = ?1 AND expires_at > ?2`,
				threadId,
				new Date(nowMs).toISOString(),
			),
		][0] ?? null
	);
}

/**
 * Take the conversations these targets belong to, or keep them for longer: all
 * of them, or none when another agent has one. Describes the first one found.
 */
export function _claimImpl(sql: SqlLike, targets: ClaimTarget[], agent: string, nowMs: number): ClaimResult {
	const threads = [...new Set(targets.map((t) => threadOf(sql, t)).filter((t) => t !== null))];
	if (threads.length === 0) return { status: "not_found" };
	for (const threadId of threads) {
		const claim = _getClaimImpl(sql, threadId, nowMs);
		if (claim && !sameAgent(claim.agent, agent)) return { status: "held", by: claim.agent, until: claim.expires_at };
	}
	const until = new Date(nowMs + CLAIM_TTL_MS).toISOString();
	for (const threadId of threads) {
		sql.exec(
			`INSERT INTO conversation_claims (thread_id, agent, expires_at) VALUES (?1, ?2, ?3)
			 ON CONFLICT(thread_id) DO UPDATE SET agent = ?2, expires_at = ?3`,
			threadId,
			agent,
			until,
		);
	}
	const [threadId] = threads;
	const mail = [
		...sql.exec<{ has_draft: number; last_in: string | null; last_out: string | null }>(
			`SELECT MAX(folder_id = '${Folders.DRAFT}') AS has_draft,
				MAX(CASE WHEN folder_id NOT IN ('${Folders.SENT}', '${Folders.DRAFT}') THEN date END) AS last_in,
				MAX(CASE WHEN folder_id = '${Folders.SENT}' THEN date END) AS last_out
			 FROM emails WHERE (thread_id = ?1 OR id = ?1) AND folder_id NOT IN ${JUNK}`,
			threadId,
		),
	][0];
	const followUp = [
		...sql.exec<{ state: FollowUpState; note: string; set_by: string; updated_at: string }>(
			`SELECT state, note, set_by, updated_at FROM follow_ups WHERE thread_id = ?1 AND updated_at >= ?2`,
			threadId,
			mail?.last_in ?? "",
		),
	][0];
	return {
		status: "claimed",
		thread_id: threadId,
		until,
		has_draft: !!mail?.has_draft,
		already_answered: !!mail?.last_out && mail.last_out > (mail.last_in ?? ""),
		awaiting_approval: openRequest(sql, threadId, nowMs) !== null,
		follow_up: followUp ?? null,
	};
}

/** End a claim early. False when the agent doesn't hold it. An answer waiting for approval still keeps others out. */
export function _releaseClaimImpl(sql: SqlLike, threadId: string, agent: string, nowMs: number): boolean {
	const claim = _getClaimImpl(sql, threadId, nowMs);
	if (!claim || !sameAgent(claim.agent, agent)) return false;
	_clearClaimImpl(sql, threadId);
	return true;
}

/** A person frees the conversation. They decide on an answer that waits for approval instead. */
export function _clearClaimImpl(sql: SqlLike, threadId: string): void {
	sql.exec(`DELETE FROM conversation_claims WHERE thread_id = ?1`, threadId);
}
