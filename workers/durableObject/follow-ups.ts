// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

/**
 * Follow-ups per conversation, and the log of what agents did (migration 43).
 * Pure `_xImpl(sql, ...)` functions, tested against node:sqlite
 * (test/durableObject/follow-ups.test.ts).
 *
 * Only what someone set is stored. Whether a conversation needs action now is
 * worked out from its mail on each read, so a new reply, a sent answer or a
 * late move to Quarantine counts at once.
 */

import { Folders } from "../../shared/folders";
import { NO_ANSWER_INTENTS } from "../../shared/intent";
import type { AgentAction, AgentActionKind, FollowUp, FollowUpItem, FollowUpReason, FollowUpState } from "../../shared/follow-up";
import type { SqlLike } from "./catchall-intel";
import { _getClaimImpl } from "./claims";

/** Mail from someone who wants an answer, that the security scan let through. */
const ASKS = `e.folder_id = '${Folders.INBOX}' AND e.intent IS NOT NULL
	AND e.intent NOT IN (${NO_ANSWER_INTENTS.map((i) => `'${i}'`).join(", ")})
	AND CASE WHEN json_valid(e.security_verdict) THEN json_extract(e.security_verdict, '$.action') END = 'allow'`;
/** A reply nobody answered shows up by itself for this long. */
const REPLIED_WINDOW_MS = 14 * 24 * 60 * 60 * 1000;
const MAX_ITEMS = 200;
const MAX_ACTIONS = 500;
/** Mail here is not part of a conversation that anyone should act on. */
const JUNK = `('${Folders.QUARANTINE}', '${Folders.SPAM}', '${Folders.TRASH}')`;

export interface FollowUpSetter {
	name: string;
	agent: boolean;
}

interface Conversation extends Partial<Omit<FollowUp, "thread_id">> {
	thread_id: string;
	last_in: string | null;
	last_inbox: string | null;
	last_out: string | null;
	has_draft: number;
	has_choice: number;
}

function classify(c: Conversation, nowIso: string): { reason: FollowUpReason; later: boolean } | null {
	const lastOut = c.last_out ?? "";
	const answeredLast = !!c.last_in && c.last_in > lastOut;
	if (!c.state) return { reason: c.last_out ? "replied" : "asked", later: false };
	const since = c.updated_at ?? "";
	const ahead = !!c.due_at && c.due_at > nowIso;
	const scheduled = { reason: "scheduled" as const, later: true };

	if (answeredLast && (c.last_in as string) > since) {
		if ((c.last_inbox ?? "") > since) return { reason: "replied", later: false };
		// Someone filed the new reply away.
		return c.state === "todo" && ahead ? scheduled : null;
	}
	if (c.state === "done") return null;
	if (c.state === "waiting") {
		// Writing again after the date starts a new wait.
		return c.due_at && !ahead && lastOut <= c.due_at ? { reason: "no_reply", later: false } : { reason: "waiting", later: true };
	}
	if (ahead) return scheduled;
	if (c.due_at) return lastOut > c.due_at ? null : { reason: "due", later: false };
	return lastOut > since ? null : { reason: "flagged", later: false };
}

/**
 * Conversations to act on now, and those set aside. `auto` also finds replies
 * and first messages that nobody answered and nobody set anything on.
 */
export function _listFollowUpsImpl(
	sql: SqlLike,
	nowMs: number,
	auto: boolean,
	threadId: string | null = null,
): { now: FollowUpItem[]; later: FollowUpItem[] } {
	const nowIso = new Date(nowMs).toISOString();
	const rows = [
		...sql.exec<Conversation>(
			`WITH picked AS (
				SELECT thread_id FROM follow_ups WHERE ?3 IS NULL OR thread_id = ?3
				UNION
				SELECT COALESCE(thread_id, id) FROM emails
				WHERE ?1 = 1 AND ?3 IS NULL AND folder_id = '${Folders.INBOX}' AND date >= ?2
			)
			SELECT p.thread_id, f.state, f.due_at, f.note, f.set_by, f.set_by_agent, f.updated_at,
				MAX(CASE WHEN e.folder_id NOT IN ('${Folders.SENT}', '${Folders.DRAFT}') THEN e.date END) AS last_in,
				MAX(CASE WHEN e.folder_id = '${Folders.INBOX}' THEN e.date END) AS last_inbox,
				MAX(CASE WHEN e.folder_id = '${Folders.SENT}' THEN e.date END) AS last_out,
				MAX(e.folder_id = '${Folders.DRAFT}') AS has_draft,
				MAX(e.folder_id = '${Folders.DRAFT}' AND e.draft_options IS NOT NULL) AS has_choice
			FROM picked p
			JOIN emails e ON (e.thread_id = p.thread_id OR (e.thread_id IS NULL AND e.id = p.thread_id))
				AND e.folder_id NOT IN ${JUNK}
			LEFT JOIN follow_ups f ON f.thread_id = p.thread_id
			GROUP BY p.thread_id
			HAVING f.thread_id IS NOT NULL OR (last_out IS NOT NULL AND last_inbox > last_out)
				OR (last_out IS NULL AND MAX(${ASKS}) = 1)`,
			auto ? 1 : 0,
			new Date(nowMs - REPLIED_WINDOW_MS).toISOString(),
			threadId,
		),
	];
	const now: FollowUpItem[] = [];
	const later: FollowUpItem[] = [];
	for (const c of rows) {
		const found = classify(c, nowIso);
		if (!found) continue;
		const latest = [
			...sql.exec<{ id: string; subject: string | null; sender: string | null; date: string | null; intent: string | null }>(
				`SELECT id, subject, sender, date, intent FROM emails
				 WHERE (thread_id = ?1 OR (thread_id IS NULL AND id = ?1)) AND folder_id NOT IN ${JUNK}
				 ORDER BY folder_id = '${Folders.DRAFT}', date DESC, id DESC LIMIT 1`,
				c.thread_id,
			),
		][0];
		if (!latest) continue;
		(found.later ? later : now).push({
			thread_id: c.thread_id,
			email_id: latest.id,
			subject: latest.subject,
			sender: latest.sender,
			date: latest.date,
			intent: latest.intent,
			reason: found.reason,
			due_at: c.due_at ?? null,
			note: c.note ?? "",
			set_by: c.set_by ?? null,
			set_by_agent: !!c.set_by_agent,
			has_draft: !!c.has_draft,
			has_choice: !!c.has_choice,
			claimed_by: _getClaimImpl(sql, c.thread_id, nowMs)?.agent ?? null,
		});
	}
	const newest = (a: FollowUpItem, b: FollowUpItem) => (b.date ?? "").localeCompare(a.date ?? "");
	const soonest = (a: FollowUpItem, b: FollowUpItem) =>
		(a.due_at ?? "9999").localeCompare(b.due_at ?? "9999") || newest(a, b);
	return { now: now.sort(newest).slice(0, MAX_ITEMS), later: later.sort(soonest).slice(0, MAX_ITEMS) };
}

export function _getFollowUpImpl(sql: SqlLike, threadId: string): FollowUp | null {
	return [...sql.exec<FollowUp>(`SELECT * FROM follow_ups WHERE thread_id = ?1`, threadId)][0] ?? null;
}

/** False when the conversation has no mail outside Quarantine, Spam and Trash. A missing note keeps the old one. */
export function _setFollowUpImpl(
	sql: SqlLike,
	threadId: string,
	input: { state: FollowUpState; dueAt?: string | null; note?: string },
	by: FollowUpSetter,
	nowMs: number,
): boolean {
	const known = [
		...sql.exec(
			`SELECT 1 FROM emails WHERE (thread_id = ?1 OR (thread_id IS NULL AND id = ?1)) AND folder_id NOT IN ${JUNK} LIMIT 1`,
			threadId,
		),
	];
	if (known.length === 0) return false;
	const dueAt = input.dueAt && input.state !== "done" ? new Date(input.dueAt).toISOString() : null;
	sql.exec(
		`INSERT INTO follow_ups (thread_id, state, due_at, note, set_by, set_by_agent, updated_at, notified)
		 VALUES (?1, ?2, ?3, COALESCE(?4, ''), ?5, ?6, ?7, 0)
		 ON CONFLICT(thread_id) DO UPDATE SET state = ?2, due_at = ?3, note = COALESCE(?4, note),
			set_by = ?5, set_by_agent = ?6, updated_at = ?7, notified = 0`,
		threadId,
		input.state,
		dueAt,
		input.note ?? null,
		by.name,
		by.agent ? 1 : 0,
		new Date(nowMs).toISOString(),
	);
	return true;
}

/** When the next reminder is due, in milliseconds. */
export function _nextFollowUpDueImpl(sql: SqlLike): number | null {
	const row = [
		...sql.exec<{ due: string | null }>(`SELECT MIN(due_at) AS due FROM follow_ups WHERE notified = 0 AND state != 'done'`),
	][0];
	return row?.due ? Date.parse(row.due) : null;
}

/** Reminders to push now. Each one is returned once. */
export function _takeDueFollowUpsImpl(sql: SqlLike, nowMs: number): FollowUpItem[] {
	const due = [
		...sql.exec<{ thread_id: string }>(
			`UPDATE follow_ups SET notified = 1
			 WHERE notified = 0 AND state != 'done' AND due_at <= ?1 RETURNING thread_id`,
			new Date(nowMs).toISOString(),
		),
	];
	return due
		.flatMap((r) => _listFollowUpsImpl(sql, nowMs, false, r.thread_id).now)
		.filter((i) => i.reason === "due" || i.reason === "no_reply");
}

// ── What agents did ────────────────────────────────────────────────

export interface ActionTarget {
	subject: string | null;
	thread_id: string | null;
	folder_id: string;
	read: number;
}

type Undo =
	| { kind: "move"; from: string; to: string }
	| { kind: "mark"; read: number }
	| { kind: "follow_up"; previous: FollowUp | null; setAt: string };

export interface NewAgentAction {
	actor: string;
	action: AgentActionKind;
	emailId?: string | null;
	threadId?: string | null;
	detail?: string | null;
	/** The email as it was before, for actions that change or remove it. */
	before?: ActionTarget | null;
	/** The follow-up as it was before. */
	previousFollowUp?: FollowUp | null;
}

export function _getActionTargetImpl(sql: SqlLike, emailId: string): ActionTarget | null {
	return (
		[
			...sql.exec<ActionTarget>(
				`SELECT subject, COALESCE(thread_id, id) AS thread_id, folder_id, read FROM emails WHERE id = ?1`,
				emailId,
			),
		][0] ?? null
	);
}

function undoFor(sql: SqlLike, a: NewAgentAction, after: ActionTarget | null): Undo | null {
	if (a.action === "move" && a.before && after && after.folder_id !== a.before.folder_id) {
		return { kind: "move", from: a.before.folder_id, to: after.folder_id };
	}
	if (a.action === "mark" && a.before && after && after.read !== a.before.read) {
		return { kind: "mark", read: a.before.read };
	}
	if (a.action === "follow_up" && a.threadId) {
		const current = _getFollowUpImpl(sql, a.threadId);
		if (current) return { kind: "follow_up", previous: a.previousFollowUp ?? null, setAt: current.updated_at };
	}
	return null;
}

export function _recordAgentActionImpl(sql: SqlLike, a: NewAgentAction, nowMs: number): void {
	const after = a.emailId ? _getActionTargetImpl(sql, a.emailId) : null;
	// Changing nothing is not worth a line.
	const undo = undoFor(sql, a, after);
	if ((a.action === "move" || a.action === "mark") && !undo) return;
	const threadId = a.threadId ?? a.before?.thread_id ?? after?.thread_id ?? null;
	const subject =
		a.before?.subject ??
		after?.subject ??
		(threadId
			? [
					...sql.exec<{ subject: string | null }>(
						`SELECT subject FROM emails WHERE thread_id = ?1 OR id = ?1 ORDER BY date DESC LIMIT 1`,
						threadId,
					),
				][0]?.subject
			: null) ??
		null;
	sql.exec(
		`INSERT INTO agent_actions (at, actor, action, email_id, thread_id, subject, detail, undo)
		 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)`,
		new Date(nowMs).toISOString(),
		a.actor.slice(0, 60),
		a.action,
		a.emailId ?? null,
		threadId,
		subject,
		a.detail ?? null,
		undo ? JSON.stringify(undo) : null,
	);
	sql.exec(
		`DELETE FROM agent_actions WHERE id <= (SELECT id FROM agent_actions ORDER BY id DESC LIMIT 1 OFFSET ?1)`,
		MAX_ACTIONS,
	);
}

type ActionRow = Omit<AgentAction, "can_undo" | "undone"> & { undo: string | null; undone: number };

export function _listAgentActionsImpl(sql: SqlLike, sinceMs: number, limit = 50): AgentAction[] {
	return [
		...sql.exec<ActionRow>(
			`SELECT * FROM agent_actions WHERE at >= ?1 ORDER BY id DESC LIMIT ?2`,
			new Date(sinceMs).toISOString(),
			limit,
		),
	].map(({ undo, undone, ...row }) => ({ ...row, can_undo: !!undo && !undone, undone: !!undone }));
}

/** Put things back as they were. False when that no longer fits what is there now. */
export function _undoAgentActionImpl(sql: SqlLike, id: number): boolean {
	const row = [...sql.exec<ActionRow>(`SELECT * FROM agent_actions WHERE id = ?1 AND undone = 0`, id)][0];
	if (!row?.undo) return false;
	const undo = JSON.parse(row.undo) as Undo;
	if (undo.kind === "follow_up") {
		const current = _getFollowUpImpl(sql, row.thread_id as string);
		if (!current || current.updated_at !== undo.setAt) return false;
		sql.exec(`DELETE FROM follow_ups WHERE thread_id = ?1`, row.thread_id);
		const p = undo.previous;
		if (p) {
			sql.exec(
				`INSERT INTO follow_ups (thread_id, state, due_at, note, set_by, set_by_agent, updated_at, notified)
				 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)`,
				p.thread_id, p.state, p.due_at, p.note, p.set_by, p.set_by_agent, p.updated_at, p.notified,
			);
		}
	} else {
		const current = _getActionTargetImpl(sql, row.email_id as string);
		if (!current) return false;
		if (undo.kind === "move") {
			const folder = [...sql.exec(`SELECT 1 FROM folders WHERE id = ?1`, undo.from)];
			if (current.folder_id !== undo.to || folder.length === 0) return false;
			sql.exec(`UPDATE emails SET folder_id = ?2 WHERE id = ?1`, row.email_id, undo.from);
		} else {
			sql.exec(`UPDATE emails SET read = ?2 WHERE id = ?1`, row.email_id, undo.read);
		}
	}
	sql.exec(`UPDATE agent_actions SET undone = 1 WHERE id = ?1`, id);
	return true;
}
