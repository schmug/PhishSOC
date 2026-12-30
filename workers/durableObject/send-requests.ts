// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

/**
 * Pending send requests (issue #790, migration 38). An MCP client that wants
 * to send mail a person must approve gets a row here instead of an error. The
 * stored message never changes: an edit closes the request, and a new message
 * is a new request.
 *
 * Pure `_xImpl(sql, ...)` functions, testable against node:sqlite — same
 * pattern as `recipient-graph.ts`. `MailboxDO` exposes thin delegates. Each
 * one runs without awaiting, so a DO call sees and changes the table
 * atomically; every status change is an `UPDATE … WHERE status = …` so a
 * request leaves `pending` exactly once.
 */

import type { SqlLike } from "./catchall-intel";
import type { StoredAttachment } from "../lib/attachments";

const HOUR_MS = 60 * 60 * 1000;
export const SEND_REQUEST_TTL_MS = 72 * HOUR_MS;
/** Limits per mailbox, so a tricked client can't flood the person until they approve without reading. */
export const MAX_SEND_REQUESTS_PER_DAY = 10;
export const MAX_PENDING_SEND_REQUESTS = 20;
/** A send still marked in progress after this long was interrupted. */
export const SEND_REQUEST_SENDING_TIMEOUT_MS = 10 * 60 * 1000;

export type SendRequestStatus =
	| "pending"
	| "sending"
	| "sent"
	| "denied"
	| "expired"
	| "edited"
	| "failed";

/** What gets sent, fixed at creation. */
export interface SendRequestMessage {
	/** Also the id of the SENT row, and the R2 prefix of the attachments. */
	id: string;
	to: string | string[];
	cc: string | string[] | null;
	bcc: string | string[] | null;
	subject: string;
	/** Final HTML, quoted original included. */
	body: string;
	attachments: StoredAttachment[];
	/** Email row id being replied to; null for a new message. */
	originalRef: string | null;
	inReplyTo: string | null;
	references: string[];
	threadId: string;
	/** Hash of what the client asked for, so asking twice finds the first request. */
	dedupeKey: string;
	/** Verified Access email of the MCP client's user, if it has one. */
	requestedBy: string | null;
	/** The agent that wrote a reply. It keeps the conversation until a person decides (claims.ts). */
	agent?: string;
	/** The AI that wrote the mail, for people to read. Missing on requests from before it was kept. */
	draftedBy?: string;
}

export interface SendRequest extends SendRequestMessage {
	status: SendRequestStatus;
	createdAt: number;
	expiresAt: number;
	decidedBy: string | null;
	decidedAt: number | null;
	denyReason: string | null;
	error: string | null;
}

interface Row {
	id: string;
	status: SendRequestStatus;
	created_at: number;
	expires_at: number;
	message: string;
	body: string;
	dedupe_key: string;
	decided_by: string | null;
	decided_at: number | null;
	deny_reason: string | null;
	error: string | null;
}

function fromRow(row: Row): SendRequest {
	return {
		...(JSON.parse(row.message) as Omit<SendRequestMessage, "id" | "body" | "dedupeKey">),
		id: row.id,
		body: row.body,
		dedupeKey: row.dedupe_key,
		status: row.status,
		createdAt: Number(row.created_at),
		expiresAt: Number(row.expires_at),
		decidedBy: row.decided_by,
		decidedAt: row.decided_at === null ? null : Number(row.decided_at),
		denyReason: row.deny_reason,
		error: row.error,
	};
}

function select(sql: SqlLike, where: string, ...params: unknown[]): SendRequest[] {
	return [...sql.exec<Row>(`SELECT * FROM send_requests ${where}`, ...params)].map(fromRow);
}

/**
 * Close requests that ran out of time. Returns the ones that expired, so the
 * caller can delete their attachments. Every other function here expects this
 * to have run first (`MailboxDO` does so on each call).
 */
export function _sweepSendRequestsImpl(sql: SqlLike, nowMs: number): SendRequest[] {
	sql.exec(
		`UPDATE send_requests SET status = 'failed', body = '',
		        error = 'The send was interrupted, so it may or may not have gone out. An empty Sent folder does not prove that it did not. Ask a person before trying again.'
		 WHERE status = 'sending' AND decided_at <= ?1`,
		nowMs - SEND_REQUEST_SENDING_TIMEOUT_MS,
	);
	const expired = select(sql, `WHERE status = 'pending' AND expires_at <= ?1`, nowMs);
	if (expired.length > 0) {
		sql.exec(
			`UPDATE send_requests SET status = 'expired', body = ''
			 WHERE status = 'pending' AND expires_at <= ?1`,
			nowMs,
		);
	}
	return expired;
}

/** Why a new request is refused, or null when there is room. */
export function _sendRequestLimitImpl(sql: SqlLike, nowMs: number): string | null {
	const row = [
		...sql.exec<{ pending: number | null; today: number | null }>(
			`SELECT SUM(status = 'pending') AS pending, SUM(created_at > ?1) AS today FROM send_requests`,
			nowMs - 24 * HOUR_MS,
		),
	][0];
	if (Number(row?.pending ?? 0) >= MAX_PENDING_SEND_REQUESTS) {
		return `Too many send requests are waiting for approval (max ${MAX_PENDING_SEND_REQUESTS} per mailbox). Nothing was sent.`;
	}
	if (Number(row?.today ?? 0) >= MAX_SEND_REQUESTS_PER_DAY) {
		return `Too many send requests today (max ${MAX_SEND_REQUESTS_PER_DAY} per mailbox in 24 hours). Nothing was sent.`;
	}
	return null;
}

/**
 * Store a request. The duplicate check and the limits run in the same step, so
 * two calls for one email end up with one request.
 */
export function _createSendRequestImpl(
	sql: SqlLike,
	message: SendRequestMessage,
	nowMs: number,
): { ok: true; id: string; expiresAt: number; existed: boolean } | { ok: false; error: string } {
	const existing = _findPendingSendRequestImpl(sql, message.dedupeKey);
	if (existing) return { ok: true, id: existing.id, expiresAt: existing.expiresAt, existed: true };
	const limit = _sendRequestLimitImpl(sql, nowMs);
	if (limit) return { ok: false, error: limit };
	const { id, body, dedupeKey, ...rest } = message;
	const expiresAt = nowMs + SEND_REQUEST_TTL_MS;
	sql.exec(
		`INSERT INTO send_requests (id, status, created_at, expires_at, message, body, dedupe_key)
		 VALUES (?1, 'pending', ?2, ?3, ?4, ?5, ?6)`,
		id,
		nowMs,
		expiresAt,
		JSON.stringify(rest),
		body,
		dedupeKey,
	);
	return { ok: true, id, expiresAt, existed: false };
}

/** A pending request for the same message, so a client that retries doesn't ask twice. */
export function _findPendingSendRequestImpl(
	sql: SqlLike,
	dedupeKey: string,
): SendRequest | null {
	return select(sql, `WHERE status = 'pending' AND dedupe_key = ?1 LIMIT 1`, dedupeKey)[0] ?? null;
}

export function _getSendRequestImpl(sql: SqlLike, id: string): SendRequest | null {
	return select(sql, `WHERE id = ?1 LIMIT 1`, id)[0] ?? null;
}

/** Pending requests first, then the most recent of the rest. */
export function _listSendRequestsImpl(sql: SqlLike, limit = 50): SendRequest[] {
	return select(sql, `ORDER BY status = 'pending' DESC, created_at DESC LIMIT ?1`, limit);
}

export function _countPendingSendRequestsImpl(sql: SqlLike): number {
	const row = [
		...sql.exec<{ cnt: number }>(`SELECT COUNT(*) AS cnt FROM send_requests WHERE status = 'pending'`),
	][0];
	return Number(row?.cnt ?? 0);
}

/**
 * Take a request out of `pending`. True only for the one call that did it.
 * The body is kept while sending and dropped otherwise.
 */
export function _decideSendRequestImpl(
	sql: SqlLike,
	id: string,
	decision: { status: "sending" | "denied" | "edited"; by: string; reason?: string | null },
	nowMs: number,
): boolean {
	const rows = [
		...sql.exec<{ id: string }>(
			`UPDATE send_requests
			 SET status = ?2, decided_by = ?3, decided_at = ?4, deny_reason = ?5,
			     body = CASE WHEN ?2 = 'sending' THEN body ELSE '' END
			 WHERE id = ?1 AND status = 'pending'
			 RETURNING id`,
			id,
			decision.status,
			decision.by,
			nowMs,
			decision.reason ?? null,
		),
	];
	return rows.length > 0;
}

/** Record how an approved send ended. The message itself is in Sent. */
export function _finishSendRequestImpl(
	sql: SqlLike,
	id: string,
	result: { status: "sent" | "failed"; error?: string | null },
): void {
	sql.exec(
		`UPDATE send_requests SET status = ?2, error = ?3, body = '' WHERE id = ?1 AND status = 'sending'`,
		id,
		result.status,
		result.error ?? null,
	);
}
