// Copyright (c) 2026 Cloudflare, Inc.
// Licensed under the Apache 2.0 license found in the LICENSE file or at:
//     https://opensource.org/licenses/Apache-2.0

import { DurableObject } from "cloudflare:workers";
import { drizzle } from "drizzle-orm/durable-sqlite";
import { eq, and, or, asc, desc, sql, inArray } from "drizzle-orm";
import type { SQL } from "drizzle-orm";
import * as schema from "../db/schema";
import { Folders } from "../../shared/folders";
import type { Env } from "../types";
import type { Intent } from "../../shared/intent";
import { applyMigrations, mailboxMigrations } from "./migrations";
import { attachmentObjectKey } from "../lib/attachments";
import { reserveClaudeRun } from "../lib/claude-trigger";
import { computeVerdictMix } from "../lib/dashboard-aggregation";
import { summarizeCase } from "../lib/ai";
import { dkimObservationCutoffIso } from "../dkim/posture";
import { lookupIpGeo } from "../dmarc/geo";
import { parseStageTrace } from "../security/stage-trace";
import { resolvePtr } from "../dmarc/ptr-resolve";
import { buildDmarcSourceLabel } from "../../shared/dmarc-provider";
import type { SqlLike } from "./catchall-intel";
import {
	_getSidecarStateImpl,
	_putSidecarStateImpl,
	_acquirePollLeaseImpl,
	_appendSidecarAuditImpl,
	_findSidecarAuditPendingLabelsImpl,
	_updateSidecarAuditLabelsImpl,
	_appendSidecarEventImpl,
	_listSidecarEventsImpl,
	_latestSidecarGapImpl,
	_findEmailIdByMessageIdImpl,
	_findEmailIdByProviderMessageIdImpl,
	_listReapableEmailsImpl,
	_markBodiesReapedImpl,
	type SidecarStateRow,
	type SidecarEventRow,
} from "./sidecar-state";
import { _getEmailFeedbackImpl, _markNotPhishImpl } from "./email-feedback";
import { _appendBlockedLogImpl, _listBlockedLogImpl, _moveEmailsFromSenderImpl, type BlockedLogInput } from "./blocked-log";
import {
	_getSendContextImpl,
	_recordSentRecipientsImpl,
	parseRecipientList,
} from "./recipient-graph";
import {
	_getSendRiskLlmCacheImpl,
	_putSendRiskLlmCacheImpl,
	type CachedOutboundVerdict,
} from "./send-risk-llm-cache";
import {
	_deletePushDeviceImpl,
	_listPushDevicesImpl,
	_refreshPushDevicesImpl,
	_savePushDeviceImpl,
	type PushDevice,
} from "./push-subscriptions";
import {
	_countPendingSendRequestsImpl,
	_createSendRequestImpl,
	_decideSendRequestImpl,
	_findPendingSendRequestImpl,
	_finishSendRequestImpl,
	_getSendRequestImpl,
	_listSendRequestsImpl,
	_sendRequestLimitImpl,
	_sweepSendRequestsImpl,
	type SendRequestMessage,
} from "./send-requests";
import {
	_countThreadedEmailsImpl,
	_getThreadedEmailsImpl,
	type ThreadedCursor,
} from "./threaded-emails";
import {
	_getActionTargetImpl,
	_getFollowUpImpl,
	_listAgentActionsImpl,
	_listFollowUpsImpl,
	_nextFollowUpDueImpl,
	_recordAgentActionImpl,
	_setFollowUpImpl,
	_takeDueFollowUpsImpl,
	_undoAgentActionImpl,
	type FollowUpSetter,
	type NewAgentAction,
} from "./follow-ups";
import { _claimImpl, _clearClaimImpl, _getClaimImpl, _releaseClaimImpl, type ClaimTarget } from "./claims";
import type { ClaimResult, FollowUpInput } from "../../shared/follow-up";
import { pushDueFollowUps } from "../lib/push-notify";
import { _withSnippets, plainSnippet } from "./snippets";
import {
	_findSentThreadForReplyImpl,
	_findThreadForReferencesImpl,
	_isKnownContactImpl,
	_setSentMessageIdImpl,
} from "./threading";

const ALLOWED_SORT_COLUMNS = [
	"id",
	"subject",
	"sender",
	"recipient",
	"date",
	"read",
	"starred",
] as const;

type SortColumn = (typeof ALLOWED_SORT_COLUMNS)[number];

/**
 * Map SortColumn string names to Drizzle column references for safe
 * ORDER BY construction (no string interpolation into SQL).
 */
const SORT_COLUMN_MAP = {
	id: schema.emails.id,
	subject: schema.emails.subject,
	sender: schema.emails.sender,
	recipient: schema.emails.recipient,
	date: schema.emails.date,
	read: schema.emails.read,
	starred: schema.emails.starred,
} satisfies Record<
	SortColumn,
	(typeof schema.emails)[keyof typeof schema.emails]
>;

interface SearchFilterOptions {
	query: string;
	folder?: string;
	from?: string;
	to?: string;
	subject?: string;
	date_start?: string;
	date_end?: string;
	is_read?: boolean;
	is_starred?: boolean;
	has_attachment?: boolean;
}

interface GetEmailsOptions {
	folder?: string;
	thread_id?: string;
	page?: number;
	limit?: number;
	sortColumn?: SortColumn;
	sortDirection?: "ASC" | "DESC";
	/** Unified-inbox keyset cursor; honoured by getThreadedEmails for non-draft folders only. */
	before?: ThreadedCursor;
}

interface EmailData {
	id: string;
	subject: string;
	sender: string;
	recipient: string;
	cc?: string | null;
	bcc?: string | null;
	date: string;
	body: string;
	read?: boolean;
	starred?: boolean;
	in_reply_to?: string | null;
	email_references?: string | null;
	thread_id?: string | null;
	message_id?: string | null;
	/**
	 * Provider-native message id (issue #593): the Gmail message id when
	 * the row was ingested by an API-sidecar provider. Dedupe fallback for
	 * messages without an RFC Message-ID header; NULL for CF Email Routing
	 * ingest and outbound sends.
	 */
	provider_message_id?: string | null;
	raw_headers?: string | null;
	/** Sender-blocklist rule that filed this message into Spam (JSON {id, match, tier}). */
	blocked_by_rule?: string | null;
	/**
	 * Provenance of the row (issue #266): "agent" when the draft was
	 * authored by the agent's draft_reply / draft_email tools, "user"
	 * otherwise. Read by the outbound send-risk classifier to bump tier.
	 * Omit to inherit the column default ("user") at the SQL layer.
	 * On sent mail it says who wrote the text; the assistant learns the
	 * owner's style from "user" (workers/lib/voice.ts).
	 */
	created_by?: "agent" | "user";
	/** Name of the AI that wrote the draft this came from. Kept when a person edits it. */
	drafted_by?: string | null;
	/** Answers to choose from, on a draft (JSON, shared/draft.ts). */
	draft_options?: string | null;
	/**
	 * JSON `SendRiskRecord` for rows written to SENT (migration 32): the
	 * send-risk gate decision that let this message out. Omit for inbound.
	 */
	send_risk?: string | null;
}

interface AttachmentData {
	id: string;
	email_id: string;
	filename: string;
	mimetype: string;
	size: number;
	content_id?: string | null;
	disposition?: string | null;
}

export class MailboxDO extends DurableObject<Env> {
	declare __DURABLE_OBJECT_BRAND: never;
	db: ReturnType<typeof drizzle>;

	constructor(state: DurableObjectState, env: Env) {
		super(state, env);
		this.db = drizzle(this.ctx.storage, { schema });
		applyMigrations(this.ctx.storage.sql, mailboxMigrations, this.ctx.storage);
	}

	// ── Realtime event stream (WebSocket, hibernation API) ─────────────────
	//
	// Foreground "new mail" notifications. Clients open a WebSocket via
	// `GET /api/v1/mailboxes/:id/events` (see workers/index.ts) and the
	// inbound email handler calls `notifyNewEmail` after the sync security
	// verdict so quarantined mail doesn't surface as a desktop notification.

	async fetch(request: Request): Promise<Response> {
		if (request.headers.get("Upgrade") !== "websocket") {
			return new Response("Expected WebSocket upgrade", { status: 426 });
		}
		const pair = new WebSocketPair();
		const [client, server] = Object.values(pair) as [WebSocket, WebSocket];
		this.ctx.acceptWebSocket(server);
		return new Response(null, { status: 101, webSocket: client });
	}

	async webSocketMessage(_ws: WebSocket, _msg: ArrayBuffer | string) {
		// Server-push only; ignore anything the client sends.
	}

	async webSocketClose(
		ws: WebSocket,
		code: number,
		_reason: string,
		_wasClean: boolean,
	) {
		try {
			ws.close(code, "closing");
		} catch {
			/* already closed */
		}
	}

	async webSocketError(_ws: WebSocket, _err: unknown) {
		// Hibernation API requires the handler; nothing to do.
	}

	async notifyNewEmail(emailId: string, folderId: string) {
		const payload = JSON.stringify({
			type: "new-email",
			id: emailId,
			folder: folderId,
		});
		for (const ws of this.ctx.getWebSockets()) {
			try {
				ws.send(payload);
			} catch {
				/* dead socket — hibernation will GC */
			}
		}
	}

	// ── Email CRUD (Drizzle) ────────────────────────────────────────

	async getEmails(options: GetEmailsOptions = {}) {
		const {
			folder,
			thread_id,
			page = 1,
			limit: rawLimit = 25,
			sortColumn: rawSortColumn = "date",
			sortDirection = "DESC",
		} = options;

		// Cap pagination limit to prevent unbounded queries
		const limit = Math.min(Math.max(rawLimit, 1), 100);

		const sortColumn: SortColumn = ALLOWED_SORT_COLUMNS.includes(
			rawSortColumn as SortColumn,
		)
			? rawSortColumn
			: "date";

		const offset = (page - 1) * limit;

		const conditions: SQL[] = [];
		if (folder) {
			conditions.push(
				sql`${schema.emails.folder_id} = (SELECT id FROM folders WHERE name = ${folder} OR id = ${folder} LIMIT 1)`,
			);
		}
		if (thread_id) {
			conditions.push(eq(schema.emails.thread_id, thread_id));
		}

		const orderCol = SORT_COLUMN_MAP[sortColumn];
		const orderDir = sortDirection === "ASC" ? asc(orderCol) : desc(orderCol);

		const result = this.db
			.select({
				id: schema.emails.id,
				subject: schema.emails.subject,
				sender: schema.emails.sender,
				recipient: schema.emails.recipient,
				cc: schema.emails.cc,
				bcc: schema.emails.bcc,
				date: schema.emails.date,
				read: schema.emails.read,
				starred: schema.emails.starred,
				in_reply_to: schema.emails.in_reply_to,
				email_references: schema.emails.email_references,
				thread_id: schema.emails.thread_id,
				folder_id: schema.emails.folder_id,
				security_verdict: schema.emails.security_verdict,
				security_score: schema.emails.security_score,
				security_explanation: schema.emails.security_explanation,
				snippet: schema.emails.snippet,
				intent: schema.emails.intent,
			})
			.from(schema.emails)
			.where(conditions.length > 0 ? and(...conditions) : undefined)
			.orderBy(orderDir)
			.limit(limit)
			.offset(offset)
			.all();

		return _withSnippets(this.ctx.storage.sql as SqlLike, result).map((email) => ({
			...email,
			read: !!email.read,
			starred: !!email.starred,
		}));
	}

	/**
	 * Count total emails matching the given filters (for pagination).
	 */
	async countEmails(options: { folder?: string; thread_id?: string } = {}) {
		const { folder, thread_id } = options;
		const conditions: string[] = [];
		const params: (string | number)[] = [];

		if (folder) {
			conditions.push(
				"folder_id = (SELECT id FROM folders WHERE name = ?1 OR id = ?1 LIMIT 1)",
			);
			params.push(folder);
		}

		if (thread_id) {
			conditions.push(`thread_id = ?${params.length + 1}`);
			params.push(thread_id);
		}

		const where =
			conditions.length > 0 ? `WHERE ${conditions.join(" AND ")}` : "";
		const row = [
			...this.ctx.storage.sql.exec(
				`SELECT COUNT(*) as total FROM emails ${where}`,
				...params,
			),
		][0] as { total: number } | undefined;

		return row?.total ?? 0;
	}

	// ── Threaded queries (raw SQL — too complex for Drizzle's builder) ──

	async getThreadedEmails(options: GetEmailsOptions = {}) {
		const { folder, page = 1, limit: rawLimit = 25, before } = options;
		const limit = Math.min(Math.max(rawLimit, 1), 100);

		if (!folder) {
			// Fallback to regular getEmails if no folder specified
			return this.getEmails(options);
		}

		const offset = (page - 1) * limit;

		if (before && folder === Folders.DRAFT) {
			throw new Error("getThreadedEmails: drafts have no cursor paging");
		}

		// Thread grouping strategy:
		// For DRAFT folder: group by in_reply_to (the email being replied to).
		//   This ensures reply-drafts to different emails stay separate, even if
		//   they share a thread_id or subject. New drafts (no in_reply_to) each
		//   get their own group via their unique id.
		// For other folders:
		//   1. Primary: group by thread_id (from email threading headers)
		//   2. Fallback: group by normalized subject (strips Re:/Fwd:/FW: prefixes)
		//      for legacy emails that lack threading headers (thread_id IS NULL).
		const isDraftFolder = folder === Folders.DRAFT;

		if (isDraftFolder) {
			const result = this.ctx.storage.sql.exec(
				`WITH
				folder_emails AS (
					SELECT *,
						COALESCE(in_reply_to, id) as draft_group_key
					FROM emails
					WHERE folder_id = (SELECT id FROM folders WHERE name = ?1 OR id = ?1 LIMIT 1)
				),
				draft_stats AS (
					SELECT
						draft_group_key,
						COUNT(*) as thread_count,
						SUM(CASE WHEN read = 0 THEN 1 ELSE 0 END) as thread_unread_count,
						GROUP_CONCAT(DISTINCT sender) as participants
					FROM folder_emails
					GROUP BY draft_group_key
				),
				latest_per_group AS (
					SELECT
						fe.*,
						ROW_NUMBER() OVER (
							PARTITION BY fe.draft_group_key
							ORDER BY fe.date DESC
						) as rn
					FROM folder_emails fe
				)
				SELECT
					lp.id, lp.subject, lp.sender, lp.recipient, lp.date,
					lp.read, lp.starred, lp.thread_id, lp.folder_id,
					lp.in_reply_to, lp.email_references,
					lp.snippet, lp.created_by, lp.drafted_by,
					ds.thread_count, ds.thread_unread_count, ds.participants
				FROM latest_per_group lp
				JOIN draft_stats ds ON lp.draft_group_key = ds.draft_group_key
				WHERE lp.rn = 1
				ORDER BY lp.date DESC
				LIMIT ?2 OFFSET ?3`,
				folder,
				limit,
				offset,
			);

			const rows = _withSnippets(this.ctx.storage.sql as SqlLike, [...result] as any[]);
			return rows.map((row: any) => ({
				...row,
				read: !!row.read,
				starred: !!row.starred,
				thread_count: row.thread_count || 1,
				thread_unread_count: row.thread_unread_count || 0,
				participants: row.participants || row.sender,
			}));
		}

		// Non-draft folders: full threading logic. Lives in ./threaded-emails
		// so node:sqlite tests can drive it (test/durableObject/threaded-emails.test.ts).
		return _getThreadedEmailsImpl(this.ctx.storage.sql as SqlLike, {
			folder,
			limit,
			offset,
			before,
		});
	}

	/**
	 * Count threaded conversations in a folder (for pagination).
	 * Returns the number of conversation groups, not individual emails.
	 */
	async countThreadedEmails(folder: string) {
		const isDraftFolder = folder === Folders.DRAFT;

		if (isDraftFolder) {
			const row = [
				...this.ctx.storage.sql.exec(
					`SELECT COUNT(DISTINCT COALESCE(in_reply_to, id)) as total
					 FROM emails
					 WHERE folder_id = (SELECT id FROM folders WHERE name = ?1 OR id = ?1 LIMIT 1)`,
					folder,
				),
			][0] as { total: number } | undefined;
			return row?.total ?? 0;
		}

		return _countThreadedEmailsImpl(this.ctx.storage.sql as SqlLike, folder);
	}

	// ── Single email operations (Drizzle) ───────────────────────────

	async getEmail(id: string) {
		const email = this.db
			.select()
			.from(schema.emails)
			.where(eq(schema.emails.id, id))
			.get();

		if (!email) return null;

		const emailAttachments = this.db
			.select()
			.from(schema.attachments)
			.where(eq(schema.attachments.email_id, id))
			.all();

		return {
			...email,
			read: !!email.read,
			starred: !!email.starred,
			attachments: emailAttachments,
			feedback: _getEmailFeedbackImpl(this.ctx.storage.sql as SqlLike, id),
		};
	}

	/** Record a user "not phish" label for an email (issue #751). Idempotent. */
	async markNotPhish(id: string) {
		return _markNotPhishImpl(this.ctx.storage.sql as SqlLike, id, new Date().toISOString());
	}

	/**
	 * Fetch all emails in a thread with full bodies and attachments in
	 * two queries (one for emails, one for attachments) instead of
	 * N+1 individual getEmail calls.
	 */
	async getThreadEmails(threadId: string) {
		const emailRows = [
			...this.ctx.storage.sql.exec(
				`SELECT * FROM emails WHERE thread_id = ?1 ORDER BY date ASC`,
				threadId,
			),
		] as any[];

		if (emailRows.length === 0) return [];

		const emailIds = emailRows.map((e) => e.id as string);

		// Batch-fetch all attachments for the thread in a single query
		const placeholders = emailIds.map((_, i) => `?${i + 1}`).join(",");
		const attachmentRows = [
			...this.ctx.storage.sql.exec(
				`SELECT * FROM attachments WHERE email_id IN (${placeholders})`,
				...emailIds,
			),
		] as any[];

		// Group attachments by email_id
		const attachmentsByEmail = new Map<string, any[]>();
		for (const att of attachmentRows) {
			const list = attachmentsByEmail.get(att.email_id) || [];
			list.push(att);
			attachmentsByEmail.set(att.email_id, list);
		}

		return emailRows.map((email) => ({
			...email,
			read: !!email.read,
			starred: !!email.starred,
			attachments: attachmentsByEmail.get(email.id) || [],
		}));
	}

	async updateEmail(
		id: string,
		{ read, starred }: { read?: boolean; starred?: boolean },
	) {
		const data: { read?: number; starred?: number } = {};
		if (read !== undefined) {
			data.read = read ? 1 : 0;
		}
		if (starred !== undefined) {
			data.starred = starred ? 1 : 0;
		}

		if (Object.keys(data).length === 0) {
			return this.getEmail(id);
		}

		this.db
			.update(schema.emails)
			.set(data)
			.where(eq(schema.emails.id, id))
			.run();

		return this.getEmail(id);
	}

	async detachEmailFromThread(id: string): Promise<void> {
		this.ctx.storage.sql.exec(
			`UPDATE emails SET thread_id = id WHERE id = ?1`,
			id,
		);
	}

	async markThreadRead(threadId: string) {
		this.ctx.storage.sql.exec(
			`UPDATE emails SET read = 1 WHERE thread_id = ? AND read = 0`,
			threadId,
		);
		return { threadId, markedRead: true };
	}

	async deleteEmail(id: string) {
		const email = this.db
			.select({ id: schema.emails.id })
			.from(schema.emails)
			.where(eq(schema.emails.id, id))
			.get();

		if (!email) return null;

		const emailAttachments = this.db
			.select({
				id: schema.attachments.id,
				filename: schema.attachments.filename,
			})
			.from(schema.attachments)
			.where(eq(schema.attachments.email_id, id))
			.all();

		this.db.delete(schema.emails).where(eq(schema.emails.id, id)).run();

		return emailAttachments;
	}

	async getAttachment(id: string) {
		return (
			this.db
				.select()
				.from(schema.attachments)
				.where(eq(schema.attachments.id, id))
				.get() ?? null
		);
	}

	// ── Folders (Drizzle) ──────────────────────────────────────────────

	async getFolders() {
		const result = this.db
			.select({
				id: schema.folders.id,
				name: schema.folders.name,
				unreadCount:
					sql<number>`COALESCE(SUM(CASE WHEN ${schema.emails.read} = 0 THEN 1 ELSE 0 END), 0)`.mapWith(
						Number,
					),
			})
			.from(schema.folders)
			.leftJoin(schema.emails, eq(schema.emails.folder_id, schema.folders.id))
			.groupBy(schema.folders.id, schema.folders.name)
			.all();
		return result;
	}

	async createFolder(id: string, name: string, is_deletable: number = 1) {
		try {
			const result = this.db
				.insert(schema.folders)
				.values({ id, name, is_deletable })
				.returning({ id: schema.folders.id, name: schema.folders.name })
				.get();
			return { ...result, unreadCount: 0 };
		} catch (e: unknown) {
			if (
				e instanceof Error &&
				e.message.includes("UNIQUE constraint failed")
			) {
				return null;
			}
			throw e;
		}
	}

	async updateFolder(id: string, name: string) {
		const result = this.db
			.update(schema.folders)
			.set({ name })
			.where(eq(schema.folders.id, id))
			.returning({ id: schema.folders.id, name: schema.folders.name })
			.get();
		return result;
	}

	async deleteFolder(id: string) {
		const folder = this.db
			.select({ is_deletable: schema.folders.is_deletable })
			.from(schema.folders)
			.where(eq(schema.folders.id, id))
			.get();

		if (!folder || folder.is_deletable === 0) {
			return false;
		}

		this.db.delete(schema.folders).where(eq(schema.folders.id, id)).run();

		return true;
	}

	async moveEmail(id: string, folderId: string) {
		const folder = this.db
			.select({ id: schema.folders.id })
			.from(schema.folders)
			.where(eq(schema.folders.id, folderId))
			.get();

		if (!folder) return false;

		this.db
			.update(schema.emails)
			.set({ folder_id: folderId })
			.where(eq(schema.emails.id, id))
			.run();

		return true;
	}

	// ── Sender blocklist (spec 2026-09-27-sender-blocklist) ─────────────
	async appendBlockedLog(row: BlockedLogInput) {
		_appendBlockedLogImpl(this.ctx.storage.sql as SqlLike, row);
	}

	async listBlockedLog(limit = 50) {
		return _listBlockedLogImpl(this.ctx.storage.sql as SqlLike, limit);
	}

	/** Retroactive block: file existing Inbox/Archive mail from `match` into `toFolder`. */
	async moveEmailsFromSender(match: string, toFolder: string) {
		return _moveEmailsFromSenderImpl(this.ctx.storage.sql as SqlLike, match, [Folders.INBOX, Folders.ARCHIVE], toFolder);
	}

	/** Count one Claude run against this mailbox's hourly cap; false when it is used up. */
	async reserveClaudeRun(maxPerHour: number): Promise<boolean> {
		const key = "claudeTriggerRuns";
		const stored = (await this.ctx.storage.get<number[]>(key)) ?? [];
		const { allowed, recent } = reserveClaudeRun(stored, maxPerHour, Date.now());
		await this.ctx.storage.put(key, recent);
		return allowed;
	}

	// ── API-sidecar mode (issue #31) ────────────────────────────────────

	async getSidecarState() {
		return _getSidecarStateImpl(this.ctx.storage.sql as SqlLike);
	}

	async putSidecarState(patch: Partial<SidecarStateRow>) {
		_putSidecarStateImpl(this.ctx.storage.sql as SqlLike, patch);
	}

	async acquirePollLease(nowMs: number, ttlMs: number) {
		return _acquirePollLeaseImpl(this.ctx.storage.sql as SqlLike, nowMs, ttlMs);
	}

	async appendSidecarAudit(row: { ts: string; gmail_message_id: string; email_id: string; action: string; score: number | null; labels_applied: string; mode: string }) {
		_appendSidecarAuditImpl(this.ctx.storage.sql as SqlLike, row);
	}

	async findSidecarAuditPendingLabels(gmailMessageId: string) {
		return _findSidecarAuditPendingLabelsImpl(this.ctx.storage.sql as SqlLike, gmailMessageId);
	}

	async updateSidecarAuditLabels(id: number, labelsApplied: string) {
		_updateSidecarAuditLabelsImpl(this.ctx.storage.sql as SqlLike, id, labelsApplied);
	}

	async appendSidecarEvent(row: SidecarEventRow) {
		_appendSidecarEventImpl(this.ctx.storage.sql as SqlLike, row);
	}

	async listSidecarEvents(limit = 50) {
		return _listSidecarEventsImpl(this.ctx.storage.sql as SqlLike, limit);
	}

	async getLatestSidecarGap() {
		return _latestSidecarGapImpl(this.ctx.storage.sql as SqlLike);
	}

	async findEmailIdByMessageId(messageId: string) {
		return _findEmailIdByMessageIdImpl(this.ctx.storage.sql as SqlLike, messageId);
	}

	async findEmailIdByProviderMessageId(providerMessageId: string) {
		return _findEmailIdByProviderMessageIdImpl(this.ctx.storage.sql as SqlLike, providerMessageId);
	}

	async listReapableSidecarEmails(cutoffIso: string) {
		return _listReapableEmailsImpl(this.ctx.storage.sql as SqlLike, cutoffIso);
	}

	async markBodiesReaped(ids: string[], reapedAtIso: string) {
		return _markBodiesReapedImpl(this.ctx.storage.sql as SqlLike, ids, reapedAtIso);
	}

	// ── Search (raw SQL — dynamic condition builder) ───────────────────

	/**
	 * Build WHERE conditions and params for search queries.
	 * Shared between searchEmails and countSearchResults.
	 */
	#buildSearchConditions(
		options: SearchFilterOptions,
		tableAlias = "",
	): { conditions: string[]; params: (string | number)[] } {
		const {
			query,
			folder,
			from,
			to,
			subject,
			date_start,
			date_end,
			is_read,
			is_starred,
			has_attachment,
		} = options;
		const prefix = tableAlias ? `${tableAlias}.` : "";
		const conditions: string[] = [];
		const params: (string | number)[] = [];
		let paramIdx = 0;

		const addParam = (value: string | number) => {
			paramIdx++;
			params.push(value);
			return `?${paramIdx}`;
		};

		if (query) {
			const p1 = addParam(`%${query}%`);
			const p2 = addParam(`%${query}%`);
			const p3 = addParam(`%${query}%`);
			const p4 = addParam(`%${query}%`);
			conditions.push(
				`(${prefix}subject LIKE ${p1} OR ${prefix}body LIKE ${p2} OR ${prefix}sender LIKE ${p3} OR ${prefix}recipient LIKE ${p4} OR ${prefix}cc LIKE ${p4} OR ${prefix}bcc LIKE ${p4})`,
			);
		}
		if (folder) {
			const p = addParam(folder);
			conditions.push(
				`${prefix}folder_id = (SELECT id FROM folders WHERE name = ${p} OR id = ${p} LIMIT 1)`,
			);
		}
		if (from) {
			const p = addParam(`%${from}%`);
			conditions.push(`${prefix}sender LIKE ${p}`);
		}
		if (to) {
			const p = addParam(`%${to}%`);
			conditions.push(
				`(${prefix}recipient LIKE ${p} OR ${prefix}cc LIKE ${p} OR ${prefix}bcc LIKE ${p})`,
			);
		}
		if (subject) {
			const p = addParam(`%${subject}%`);
			conditions.push(`${prefix}subject LIKE ${p}`);
		}
		if (date_start) {
			const p = addParam(date_start);
			conditions.push(`${prefix}date >= ${p}`);
		}
		if (date_end) {
			const p = addParam(date_end);
			conditions.push(`${prefix}date <= ${p}`);
		}
		if (is_read !== undefined) {
			const p = addParam(is_read ? 1 : 0);
			conditions.push(`${prefix}read = ${p}`);
		}
		if (is_starred !== undefined) {
			const p = addParam(is_starred ? 1 : 0);
			conditions.push(`${prefix}starred = ${p}`);
		}
		if (has_attachment) {
			conditions.push(
				`${prefix}id IN (SELECT DISTINCT email_id FROM attachments)`,
			);
		}

		return { conditions, params };
	}

	async searchEmails(
		options: SearchFilterOptions & { page?: number; limit?: number },
	) {
		const { page = 1, limit: rawLimit = 25 } = options;
		const limit = Math.min(Math.max(rawLimit, 1), 100);
		const { conditions, params } = this.#buildSearchConditions(options, "e");

		const where =
			conditions.length > 0 ? `WHERE ${conditions.join(" AND ")}` : "";
		const offset = (page - 1) * limit;

		const query = `
			SELECT e.id, e.subject, e.sender, e.recipient, e.cc, e.bcc, e.date,
				e.read, e.starred, e.in_reply_to, e.email_references,
				e.thread_id, e.folder_id, e.security_verdict, e.snippet, e.intent,
				f.name as folder_name
			FROM emails e
			LEFT JOIN folders f ON e.folder_id = f.id
			${where}
			ORDER BY e.date DESC LIMIT ?${params.length + 1} OFFSET ?${params.length + 2}`;
		params.push(limit, offset);

		const result = this.ctx.storage.sql.exec(query, ...params);
		return _withSnippets(this.ctx.storage.sql as SqlLike, [...result] as any[]).map((row: any) => ({
			...row,
			read: !!row.read,
			starred: !!row.starred,
		}));
	}

	/**
	 * Count total search results matching the given filters (for pagination).
	 */
	async countSearchResults(options: SearchFilterOptions) {
		const { conditions, params } = this.#buildSearchConditions(options);

		const where =
			conditions.length > 0 ? `WHERE ${conditions.join(" AND ")}` : "";
		const query = `SELECT COUNT(*) as total FROM emails ${where}`;

		const row = [...this.ctx.storage.sql.exec(query, ...params)][0] as
			| { total: number }
			| undefined;
		return row?.total ?? 0;
	}

	// ── Threading helpers (raw SQL) ─────────────────────────────────

	async findThreadForReferences(inReplyTo: string | null, references: string[]) {
		return _findThreadForReferencesImpl(this.ctx.storage.sql as SqlLike, inReplyTo, references);
	}

	async findSentThreadForReply(subject: string, sender: string, sinceIso: string) {
		return _findSentThreadForReplyImpl(this.ctx.storage.sql as SqlLike, subject, sender, sinceIso);
	}

	async setSentMessageId(emailId: string, messageId: string): Promise<void> {
		_setSentMessageIdImpl(this.ctx.storage.sql as SqlLike, emailId, messageId);
	}

	async isKnownContact(address: string, threadId: string | null) {
		return _isKnownContactImpl(this.ctx.storage.sql as SqlLike, address, threadId);
	}

	async findThreadBySubject(
		subject: string,
		senderAddress?: string,
	): Promise<string | null> {
		const normalized = subject
			.replace(/^(?:(?:re|fwd?|fw|aw|wg|r[eé]f|sv)\s*:\s*)+/i, "")
			.trim()
			.toLowerCase();

		if (!normalized) return null;

		const result = this.ctx.storage.sql.exec(
			`SELECT thread_id, subject,
			        GROUP_CONCAT(DISTINCT LOWER(sender)) as senders,
			        GROUP_CONCAT(DISTINCT LOWER(recipient)) as recipients
			 FROM emails
			 WHERE thread_id IS NOT NULL
			   AND thread_id != id
			   AND date >= datetime('now', '-7 days')
			 GROUP BY thread_id
			 ORDER BY MAX(date) DESC
			 LIMIT 50`,
		);

		const normalizedSender = senderAddress?.toLowerCase().trim();

		for (const row of result) {
			const rowSubject = String((row as any).subject || "")
				.replace(/^(?:(?:re|fwd?|fw|aw|wg|r[eé]f|sv)\s*:\s*)+/i, "")
				.trim()
				.toLowerCase();
			if (rowSubject !== normalized) continue;

			if (normalizedSender) {
				const participantSet = new Set(
					[
						...String((row as any).senders || "").split(","),
						...String((row as any).recipients || "").split(","),
					]
						.map((a) => a.trim())
						.filter(Boolean),
				);
				if (!participantSet.has(normalizedSender)) continue;
			}

			return String((row as any).thread_id);
		}
		return null;
	}

	// ── Rate limiting (raw SQL) ─────────────────────────────────────

	/**
	 * Check if the mailbox has exceeded the send rate limit.
	 * Limits: 20 emails per hour, 100 per day per mailbox.
	 * Returns null if under limit, or an error message string if exceeded.
	 */
	async checkSendRateLimit(): Promise<string | null> {
		const hourRow = [
			...this.ctx.storage.sql.exec(
				`SELECT COUNT(*) as cnt FROM emails
			 WHERE folder_id = ?1
			   AND date >= datetime('now', '-1 hour')`,
				Folders.SENT,
			),
		][0] as { cnt: number } | undefined;

		if ((hourRow?.cnt ?? 0) >= 20) {
			return "Rate limit exceeded: max 20 emails per hour per mailbox";
		}

		const dayRow = [
			...this.ctx.storage.sql.exec(
				`SELECT COUNT(*) as cnt FROM emails
			 WHERE folder_id = ?1
			   AND date >= datetime('now', '-1 day')`,
				Folders.SENT,
			),
		][0] as { cnt: number } | undefined;

		if ((dayRow?.cnt ?? 0) >= 100) {
			return "Rate limit exceeded: max 100 emails per day per mailbox";
		}

		return null;
	}

	// ── Email creation (Drizzle) ─────────────────────────────────────

	async createEmail(
		folder: string,
		email: EmailData,
		attachments: AttachmentData[],
	) {
		// Resolve folder name or ID to the actual folder ID.
		const folderRow = this.db
			.select({ id: schema.folders.id })
			.from(schema.folders)
			.where(or(eq(schema.folders.id, folder), eq(schema.folders.name, folder)))
			.limit(1)
			.get();

		if (!folderRow) {
			throw new Error(
				`createEmail: folder "${folder}" not found. ` +
					"Ensure the folder exists before inserting an email.",
			);
		}

		const folderId = folderRow.id;
		const isSent = folderId === Folders.SENT;

		// Sent emails are always read — the sender obviously knows what they wrote.
		// This prevents sent replies from inflating thread_unread_count.
		this.db
			.insert(schema.emails)
			.values({
				id: email.id,
				folder_id: folderId,
				subject: email.subject,
				sender: email.sender,
				recipient: email.recipient,
				cc: email.cc ?? null,
				bcc: email.bcc ?? null,
				date: email.date,
				read: isSent ? 1 : email.read ? 1 : 0,
				starred: email.starred ? 1 : 0,
				body: email.body,
				snippet: plainSnippet(email.body),
				in_reply_to: email.in_reply_to ?? null,
				email_references: email.email_references ?? null,
				thread_id: email.thread_id ?? null,
				message_id: email.message_id ?? null,
				provider_message_id: email.provider_message_id ?? null,
				raw_headers: email.raw_headers ?? null,
				blocked_by_rule: email.blocked_by_rule ?? null,
				created_by: email.created_by ?? "user",
				drafted_by: email.drafted_by ?? null,
				draft_options: email.draft_options ?? null,
				send_risk: email.send_risk ?? null,
			})
			.run();

		if (attachments.length > 0) {
			this.db.insert(schema.attachments).values(attachments).run();
		}

		// Outbound recipient history (migration 32). Best-effort: the SENT
		// row is already written and delivery may be under way, so a
		// history-write failure must never fail the send.
		if (isSent) {
			try {
				_recordSentRecipientsImpl(
					this.ctx.storage.sql as SqlLike,
					parseRecipientList(email.recipient, email.cc, email.bcc),
					new Date().toISOString(),
				);
			} catch (e) {
				console.error("createEmail: recipient_graph update failed:", (e as Error).message);
			}
		}
	}

	/**
	 * Mailbox state the outbound send-risk classifier needs, in one RPC:
	 * recipient history, per-domain send counts, lookalike anchor domains,
	 * and the verdict of the message being replied to or forwarded.
	 */
	async getSendContext(args: { addresses: string[]; originalRef?: string | null }) {
		return _getSendContextImpl(this.ctx.storage.sql as SqlLike, args);
	}

	/** Outbound LLM send-risk verdict cache (migration 33): preflight writes, the send gate reads. */
	async getSendRiskLlmCache(key: string) {
		return _getSendRiskLlmCacheImpl(this.ctx.storage.sql as SqlLike, key, Date.now());
	}

	async putSendRiskLlmCache(key: string, verdict: CachedOutboundVerdict) {
		_putSendRiskLlmCacheImpl(this.ctx.storage.sql as SqlLike, key, verdict, Date.now());
	}

	/** The newest mail a person typed here, forwards left out. */
	async getTypedMail(limit: number): Promise<Array<{ date: string; body: string }>> {
		return [
			...this.ctx.storage.sql.exec<{ date: string; body: string }>(
				`SELECT date, body FROM emails
				 WHERE folder_id = ?1 AND created_by = 'user' AND body IS NOT NULL AND subject NOT LIKE 'Fwd:%'
				 ORDER BY date DESC LIMIT ?2`,
				Folders.SENT,
				limit,
			),
		];
	}

	async setIntent(emailId: string, intent: Intent): Promise<void> {
		this.db.update(schema.emails).set({ intent }).where(eq(schema.emails.id, emailId)).run();
	}

	// ── Security pipeline persistence ──────────────────────────────

	async persistSecurityVerdict(
		emailId: string,
		data: {
			verdict_json: string;
			score: number;
			explanation: string;
			/**
			 * JSON-encoded `StageRecord[]` (issue #128). Optional so the
			 * deep-scan path — which only updates the verdict score on
			 * upgrade — doesn't need to thread a trace it never measured.
			 * When omitted the column is left untouched.
			 */
			stage_trace_json?: string;
		},
	) {
		const patch: Record<string, unknown> = {
			security_verdict: data.verdict_json,
			security_score: data.score,
			security_explanation: data.explanation,
		};
		if (data.stage_trace_json !== undefined) {
			patch.stage_trace = data.stage_trace_json;
		}
		this.db
			.update(schema.emails)
			.set(patch)
			.where(eq(schema.emails.id, emailId))
			.run();
	}

	async insertUrls(
		emailId: string,
		urls: Array<{
			url: string;
			display_text: string | null;
			is_homograph: number;
			is_shortener: number;
		}>,
	) {
		if (urls.length === 0) return;
		this.db
			.insert(schema.urls)
			.values(
				urls.map((u) => ({
					id: crypto.randomUUID(),
					email_id: emailId,
					url: u.url,
					display_text: u.display_text,
					is_homograph: u.is_homograph,
					is_shortener: u.is_shortener,
				})),
			)
			.run();
	}

	/** Read all URL rows for a message — used by the async deep-scan stage. */
	async getUrlsForEmail(emailId: string) {
		return this.db
			.select()
			.from(schema.urls)
			.where(eq(schema.urls.email_id, emailId))
			.all();
	}

	async updateUrlScan(
		urlId: string,
		data: {
			resolved_url?: string | null;
			page_title?: string | null;
			fetch_status?: string;
			verdict?: string | null;
		},
	) {
		this.db
			.update(schema.urls)
			.set(data)
			.where(eq(schema.urls.id, urlId))
			.run();
	}

	/** Store a URL Scanner result (#754). Separate from `updateUrlScan` (deep-scan). */
	async updateUrlScannerResult(
		urlId: string,
		data: {
			scan_uuid: string;
			scan_status: "pending" | "done";
			scan_malicious?: boolean | null;
			scan_categories?: string[];
			scan_final_url?: string | null;
		},
	) {
		this.db
			.update(schema.urls)
			.set({
				scan_uuid: data.scan_uuid,
				scan_status: data.scan_status,
				scan_malicious: data.scan_malicious == null ? null : data.scan_malicious ? 1 : 0,
				scan_categories: data.scan_categories ? JSON.stringify(data.scan_categories) : null,
				scan_final_url: data.scan_final_url ?? null,
			})
			.where(eq(schema.urls.id, urlId))
			.run();
	}

	async getAttachmentsForEmail(emailId: string) {
		return this.db
			.select()
			.from(schema.attachments)
			.where(eq(schema.attachments.email_id, emailId))
			.all();
	}

	async updateAttachmentScan(
		attachmentId: string,
		data: { scan_status: string; scan_verdict?: string | null },
	) {
		this.db
			.update(schema.attachments)
			.set(data)
			.where(eq(schema.attachments.id, attachmentId))
			.run();
	}

	// ── Pipeline runs (real p95 latency) ─────────────────────────────

	async recordPipelineRunStart(input: {
		runId: string;
		emailId: string;
		startedAt: string;
	}) {
		this.db
			.insert(schema.pipelineRuns)
			.values({
				id: input.runId,
				email_id: input.emailId,
				started_at: input.startedAt,
				status: "running",
			})
			.run();
	}

	async recordPipelineRunComplete(input: {
		runId: string;
		completedAt: string;
		durationMs: number;
		status: "completed" | "failed" | "skipped";
		stageFailed?: string | null;
	}) {
		this.db
			.update(schema.pipelineRuns)
			.set({
				completed_at: input.completedAt,
				duration_ms: input.durationMs,
				status: input.status,
				stage_failed: input.stageFailed ?? null,
			})
			.where(eq(schema.pipelineRuns.id, input.runId))
			.run();
	}

	/**
	 * Pull the `duration_ms` of every completed run in the 24h window. p95 is
	 * computed in JS (SQLite has no `PERCENTILE_CONT`); the helper lives in
	 * `workers/lib/dashboard-aggregation.ts` so it's unit-testable without a
	 * runtime SQL surface.
	 */
	async getPipelineDurations24h(
		opts: { now?: string } = {},
	): Promise<number[]> {
		const nowIso = opts.now ?? new Date().toISOString();
		const dayAgoIso = new Date(
			Date.parse(nowIso) - 24 * 60 * 60 * 1000,
		).toISOString();
		const rows = this.db
			.select({ duration_ms: schema.pipelineRuns.duration_ms })
			.from(schema.pipelineRuns)
			.where(
				and(
					eq(schema.pipelineRuns.status, "completed"),
					sql`${schema.pipelineRuns.started_at} >= ${dayAgoIso}`,
				),
			)
			.all();
		return rows
			.map((r) => r.duration_ms)
			.filter((d): d is number => typeof d === "number");
	}

	/**
	 * Enumerate every attachment's R2 object key (`attachments/{email_id}/{id}/{filename}`)
	 * so the mailbox-delete flow can reap R2 blobs before wiping this DO.
	 */
	async listAllAttachmentKeys(): Promise<string[]> {
		const rows = this.db
			.select({
				id: schema.attachments.id,
				email_id: schema.attachments.email_id,
				filename: schema.attachments.filename,
			})
			.from(schema.attachments)
			.all();
		// Unsent requests hold attachments that have no row in the table above.
		const requested = _listSendRequestsImpl(this.ctx.storage.sql as SqlLike, 1000)
			.filter((r) => r.status !== "sent")
			.flatMap((r) => r.attachments.map((a) => attachmentObjectKey(r.id, a.id, a.filename)));
		return rows.map((r) => attachmentObjectKey(r.email_id, r.id, r.filename)).concat(requested);
	}

	/**
	 * Wipe ALL state for this mailbox DO. Used by the mailbox-delete flow.
	 */
	async reset(): Promise<void> {
		await this.ctx.storage.deleteAlarm();
		await this.ctx.storage.deleteAll();
	}

	async updateDeepScanStatus(emailId: string, status: string) {
		this.db
			.update(schema.emails)
			.set({ deep_scan_status: status })
			.where(eq(schema.emails.id, emailId))
			.run();
	}

	/**
	 * Record the inline-gateway relay outcome for an email (issue #32).
	 * Called from `receiveEmail` after `relayAfterVerdict` resolves; NULL
	 * (column default) means the domain has no relay policy, so a policy
	 * drop is written as `dropped`, never left NULL (#581).
	 */
	async setRelayStatus(emailId: string, status: "relayed" | "held" | "failed" | "dropped"): Promise<void> {
		this.db
			.update(schema.emails)
			.set({ relay_status: status })
			.where(eq(schema.emails.id, emailId))
			.run();
	}

	async getStoredVerdict(emailId: string) {
		const row = this.db
			.select({
				verdict: schema.emails.security_verdict,
				score: schema.emails.security_score,
				explanation: schema.emails.security_explanation,
				sender: schema.emails.sender,
			})
			.from(schema.emails)
			.where(eq(schema.emails.id, emailId))
			.get();
		return row ?? null;
	}

	async getSenderReputation(sender: string) {
		const row = this.db
			.select()
			.from(schema.senderReputation)
			.where(eq(schema.senderReputation.sender, sender))
			.get();
		if (!row) return null;
		return {
			sender: row.sender,
			first_seen: row.first_seen,
			last_seen: row.last_seen,
			message_count: row.message_count,
			avg_score: row.avg_score,
			flagged: row.flagged === 1,
		};
	}

	async upsertSenderReputation(sender: string, newScore: number) {
		const now = new Date().toISOString();
		const existing = this.db
			.select()
			.from(schema.senderReputation)
			.where(eq(schema.senderReputation.sender, sender))
			.get();
		if (!existing) {
			this.db
				.insert(schema.senderReputation)
				.values({
					sender,
					first_seen: now,
					last_seen: now,
					message_count: 1,
					avg_score: newScore,
					flagged: 0,
				})
				.run();
			return;
		}
		const cappedCount = Math.min(existing.message_count, 1000);
		const newAvg =
			(existing.avg_score * cappedCount + newScore) / (cappedCount + 1);
		this.db
			.update(schema.senderReputation)
			.set({
				last_seen: now,
				message_count: cappedCount + 1,
				avg_score: newAvg,
			})
			.where(eq(schema.senderReputation.sender, sender))
			.run();
	}

	async flagSender(sender: string, flagged: boolean) {
		this.db
			.update(schema.senderReputation)
			.set({ flagged: flagged ? 1 : 0 })
			.where(eq(schema.senderReputation.sender, sender))
			.run();
	}

	// ── Sender graph (issue #26) ──────────────────────────────────

	async getSenderGraphByName(
		senderName: string,
	): Promise<Array<{ sender_address: string; message_count: number }>> {
		if (!senderName) return [];
		return this.db
			.select({
				sender_address: schema.senderGraph.sender_address,
				message_count: schema.senderGraph.message_count,
			})
			.from(schema.senderGraph)
			.where(eq(schema.senderGraph.sender_name, senderName))
			.all();
	}

	async upsertSenderGraph(
		senderName: string,
		senderAddress: string,
	): Promise<void> {
		if (!senderName || !senderAddress) return;
		const now = new Date().toISOString();
		const existing = this.db
			.select({ message_count: schema.senderGraph.message_count })
			.from(schema.senderGraph)
			.where(
				and(
					eq(schema.senderGraph.sender_name, senderName),
					eq(schema.senderGraph.sender_address, senderAddress),
				),
			)
			.get();
		if (!existing) {
			this.db
				.insert(schema.senderGraph)
				.values({
					sender_name: senderName,
					sender_address: senderAddress,
					message_count: 1,
					first_seen: now,
					last_seen: now,
				})
				.run();
		} else {
			this.db
				.update(schema.senderGraph)
				.set({ message_count: existing.message_count + 1, last_seen: now })
				.where(
					and(
						eq(schema.senderGraph.sender_name, senderName),
						eq(schema.senderGraph.sender_address, senderAddress),
					),
				)
				.run();
		}
	}

	// ── Threat intel feed state ────────────────────────────────────

	async getIntelFeedState(feedId: string) {
		return (
			this.db
				.select()
				.from(schema.intelFeedState)
				.where(eq(schema.intelFeedState.feed_id, feedId))
				.get() ?? null
		);
	}

	async upsertIntelFeedState(
		feedId: string,
		data: {
			url: string;
			last_fetched_at: string;
			etag: string | null;
			entry_count: number;
			bloom_kv_key: string;
		},
	) {
		const existing = this.db
			.select()
			.from(schema.intelFeedState)
			.where(eq(schema.intelFeedState.feed_id, feedId))
			.get();
		if (!existing) {
			this.db
				.insert(schema.intelFeedState)
				.values({ feed_id: feedId, ...data })
				.run();
		} else {
			this.db
				.update(schema.intelFeedState)
				.set(data)
				.where(eq(schema.intelFeedState.feed_id, feedId))
				.run();
		}
	}

	// ── DMARC ───────────────────────────────────────────────────────

	async insertDmarcReport(
		report: {
			id: string;
			received_at: string;
			org_name: string | null;
			report_id: string | null;
			domain: string;
			date_range_begin: string | null;
			date_range_end: string | null;
			policy_p: string | null;
			raw_r2_key: string | null;
		},
		records: Array<{
			id: string;
			source_ip: string;
			count: number;
			disposition: string | null;
			dkim_result: string | null;
			spf_result: string | null;
			header_from: string | null;
		}>,
	) {
		this.db.insert(schema.dmarcReports).values(report).run();
		if (records.length > 0) {
			this.db
				.insert(schema.dmarcRecords)
				.values(records.map((r) => ({ ...r, report_id: report.id })))
				.run();
		}
		// Enrich new source IPs: PTR/provider label first (creates the rows),
		// then geo+ASN (updates them). Sequenced in one waitUntil so geo takes
		// the UPDATE path on label-created rows instead of inserting a
		// label-less row that would shadow the PTR label (see #385/#386).
		const newIps = this.getNewDmarcSourceIps(records.map((r) => r.source_ip));
		const distinctSourceIps = [...new Set(records.map((r) => r.source_ip))];
		if (distinctSourceIps.length > 0) {
			this.ctx.waitUntil(
				(async () => {
					if (newIps.length > 0) await this.enrichDmarcSources(newIps);
					await this.enrichDmarcSourcesGeo(distinctSourceIps);
				})(),
			);
		}
	}

	/** Returns IPs that still need PTR label enrichment (no row, or label unset). */
	private getNewDmarcSourceIps(candidates: string[]): string[] {
		const distinct = [...new Set(candidates)];
		return distinct.filter((ip) => {
			const existing = [
				...this.ctx.storage.sql.exec(
					`SELECT label FROM dmarc_sources WHERE source_ip = ?1`,
					ip,
				),
			] as Array<{ label: string | null }>;
			return existing.length === 0 || existing[0].label == null;
		});
	}

	/** Resolve PTR for each IP and persist into `dmarc_sources`. Best-effort; never throws. */
	private async enrichDmarcSources(ips: string[]): Promise<void> {
		for (const ip of ips) {
			try {
				const hostname = await resolvePtr(ip);
				const label = buildDmarcSourceLabel(hostname);
				this.ctx.storage.sql.exec(
					`INSERT INTO dmarc_sources (source_ip, label) VALUES (?1, ?2)
					 ON CONFLICT(source_ip) DO UPDATE SET
					   label = COALESCE(dmarc_sources.label, excluded.label)`,
					ip,
					label,
				);
			} catch {
				// Best-effort: persist a null-label row so we don't retry on the next ingest.
				try {
					this.ctx.storage.sql.exec(
						`INSERT INTO dmarc_sources (source_ip, label) VALUES (?1, NULL)
						 ON CONFLICT(source_ip) DO NOTHING`,
						ip,
					);
				} catch {
					// ignore
				}
			}
		}
	}

	/**
	 * Geo + ASN enrich the given source IPs (best-effort, nullable). Runs after
	 * `enrichDmarcSources` so the rows exist; takes the UPDATE path to add
	 * `asn`/`country` without clobbering the PTR `label`.
	 */
	private async enrichDmarcSourcesGeo(distinctIps: string[]): Promise<void> {
		if (distinctIps.length === 0) return;

		// Find IPs not yet geo-enriched (not in dmarc_sources or asn is null).
		const existingRows = this.db
			.select({
				source_ip: schema.dmarcSources.source_ip,
				asn: schema.dmarcSources.asn,
			})
			.from(schema.dmarcSources)
			.where(inArray(schema.dmarcSources.source_ip, distinctIps))
			.all();
		const existingByIp = new Map(existingRows.map((r) => [r.source_ip, r]));
		const ipsNeedingGeo = distinctIps.filter((ip) => {
			const row = existingByIp.get(ip);
			return !row || row.asn === null;
		});

		if (ipsNeedingGeo.length === 0) return;

		await Promise.all(
			ipsNeedingGeo.map(async (ip) => {
				const geo = await lookupIpGeo(ip).catch(() => ({
					asn: null,
					country: null,
				}));
				const existing = existingByIp.get(ip);
				if (existing) {
					this.db
						.update(schema.dmarcSources)
						.set({ asn: geo.asn, country: geo.country })
						.where(eq(schema.dmarcSources.source_ip, ip))
						.run();
				} else {
					this.db
						.insert(schema.dmarcSources)
						.values({
							source_ip: ip,
							asn: geo.asn,
							country: geo.country,
							label: null,
							legitimate: 0,
							notes: null,
						})
						.onConflictDoNothing()
						.run();
				}
			}),
		);
	}

	async listDmarcReports(
		options: { domain?: string; limit?: number; offset?: number } = {},
	) {
		const limit = Math.min(Math.max(options.limit ?? 50, 1), 200);
		const offset = Math.max(options.offset ?? 0, 0);
		const conditions: SQL[] = [];
		if (options.domain)
			conditions.push(eq(schema.dmarcReports.domain, options.domain));
		return this.db
			.select()
			.from(schema.dmarcReports)
			.where(conditions.length > 0 ? and(...conditions) : undefined)
			.orderBy(desc(schema.dmarcReports.received_at))
			.limit(limit)
			.offset(offset)
			.all();
	}

	async getDmarcRecords(reportId: string) {
		return this.db
			.select()
			.from(schema.dmarcRecords)
			.where(eq(schema.dmarcRecords.report_id, reportId))
			.all();
	}

	// ── Cases (TheHive-lite) ────────────────────────────────────────

	async createCase(input: {
		title: string;
		notes?: string;
		emailId?: string;
		observables?: Array<{ kind: string; value: string }>;
		score?: number | null;
		stage_trace?: string | null;
		/**
		 * Aggregate pipeline confidence in [0,1] copied from
		 * FinalVerdict.confidence at case-creation time (issue #224).
		 * Null/undefined leaves the column NULL — the UI renders "—".
		 */
		confidence?: number | null;
	}) {
		const id = crypto.randomUUID();
		const now = new Date().toISOString();
		const summaryStatus = input.emailId ? "pending" : null;
		this.db
			.insert(schema.cases)
			.values({
				id,
				created_at: now,
				updated_at: now,
				status: "open",
				title: input.title.slice(0, 500),
				notes: input.notes ?? null,
				shared_to_hub: 0,
				hub_event_uuid: null,
				score: input.score ?? null,
				summary: null,
				summary_status: summaryStatus,
				stage_trace: input.stage_trace ?? null,
				confidence: input.confidence ?? null,
			})
			.run();
		if (input.emailId) {
			this.db
				.insert(schema.caseEmails)
				.values({ case_id: id, email_id: input.emailId })
				.run();
		}
		if (input.observables && input.observables.length > 0) {
			this.db
				.insert(schema.caseObservables)
				.values(
					input.observables.map((o) => ({
						id: crypto.randomUUID(),
						case_id: id,
						kind: o.kind,
						value: o.value,
					})),
				)
				.run();
		}
		return { id };
	}

	async listCases(
		options: { status?: string; limit?: number; offset?: number } = {},
	) {
		const limit = Math.min(Math.max(options.limit ?? 50, 1), 200);
		const offset = Math.max(options.offset ?? 0, 0);
		const conditions: SQL[] = [];
		if (options.status)
			conditions.push(eq(schema.cases.status, options.status));
		return this.db
			.select()
			.from(schema.cases)
			.where(conditions.length > 0 ? and(...conditions) : undefined)
			.orderBy(desc(schema.cases.updated_at))
			.limit(limit)
			.offset(offset)
			.all();
	}

	async getCase(id: string) {
		const row = this.db
			.select()
			.from(schema.cases)
			.where(eq(schema.cases.id, id))
			.get();
		if (!row) return null;
		const emails = this.db
			.select()
			.from(schema.caseEmails)
			.where(eq(schema.caseEmails.case_id, id))
			.all();
		const observables = this.db
			.select()
			.from(schema.caseObservables)
			.where(eq(schema.caseObservables.case_id, id))
			.all();
		const rawTrace = row.stage_trace ?? null;
		const stage_trace = parseStageTrace(rawTrace);
		const stage_trace_error =
			stage_trace === null &&
			typeof rawTrace === "string" &&
			rawTrace.length > 0
				? "malformed"
				: null;
		return {
			...row,
			stage_trace,
			stage_trace_error,
			confidence: typeof row.confidence === "number" ? row.confidence : null,
			emails,
			observables,
		};
	}

	async updateCase(
		id: string,
		changes: {
			status?: string;
			notes?: string;
			shared_to_hub?: boolean;
			hub_event_uuid?: string | null;
		},
	) {
		const patch: Record<string, unknown> = {
			updated_at: new Date().toISOString(),
		};
		if (changes.status !== undefined) patch.status = changes.status;
		if (changes.notes !== undefined) patch.notes = changes.notes;
		if (changes.shared_to_hub !== undefined)
			patch.shared_to_hub = changes.shared_to_hub ? 1 : 0;
		if (changes.hub_event_uuid !== undefined)
			patch.hub_event_uuid = changes.hub_event_uuid;
		this.db
			.update(schema.cases)
			.set(patch)
			.where(eq(schema.cases.id, id))
			.run();
	}

	async deleteCase(id: string) {
		this.db.delete(schema.cases).where(eq(schema.cases.id, id)).run();
	}

	async addCaseObservable(caseId: string, kind: string, value: string) {
		const id = crypto.randomUUID();
		this.db
			.insert(schema.caseObservables)
			.values({ id, case_id: caseId, kind, value })
			.run();
		return { id };
	}

	async generateCaseSummary(caseId: string): Promise<void> {
		const row = this.db
			.select()
			.from(schema.cases)
			.where(eq(schema.cases.id, caseId))
			.get();
		if (!row) return;

		const linked = this.db
			.select()
			.from(schema.caseEmails)
			.where(eq(schema.caseEmails.case_id, caseId))
			.limit(1)
			.get();

		const finalize = (status: "ready" | "failed", summary: string | null) => {
			this.db
				.update(schema.cases)
				.set({
					summary,
					summary_status: status,
					updated_at: new Date().toISOString(),
				})
				.where(eq(schema.cases.id, caseId))
				.run();
		};

		if (!linked) {
			finalize("failed", null);
			return;
		}

		const email = await this.getEmail(linked.email_id);
		if (!email) {
			finalize("failed", null);
			return;
		}

		const summary = await summarizeCase(this.env.AI, {
			subject: email.subject ?? "",
			sender: email.sender ?? "",
			bodyHtml: email.body ?? null,
			score: typeof row.score === "number" ? row.score : null,
		});

		if (!summary) {
			finalize("failed", null);
			return;
		}

		finalize("ready", summary);
	}

	async getDmarcSummary(domain: string, sinceIso: string) {
		const rows = [
			...this.ctx.storage.sql.exec(
				`SELECT
				   r.source_ip as source_ip,
				   SUM(r.count) as total_count,
				   SUM(CASE WHEN r.dkim_result = 'pass' OR r.spf_result = 'pass' THEN r.count ELSE 0 END) as pass_count,
				   SUM(CASE WHEN r.disposition = 'quarantine' THEN r.count ELSE 0 END) as quarantine_count,
				   SUM(CASE WHEN r.disposition = 'reject' THEN r.count ELSE 0 END) as reject_count,
				   MIN(rep.received_at) as first_seen,
				   MAX(rep.received_at) as last_seen,
				   ds.label as label,
				   COALESCE(ds.legitimate, 0) as legitimate,
				   ds.asn as asn,
				   ds.country as country
				 FROM dmarc_records r
				 JOIN dmarc_reports rep ON rep.id = r.report_id
				 LEFT JOIN dmarc_sources ds ON ds.source_ip = r.source_ip
				 WHERE rep.domain = ?1 AND rep.received_at >= ?2
				 GROUP BY r.source_ip, ds.asn, ds.country
				 ORDER BY total_count DESC
				 LIMIT 200`,
				domain,
				sinceIso,
			),
		] as Array<{
			source_ip: string;
			total_count: number;
			pass_count: number;
			quarantine_count: number;
			reject_count: number;
			first_seen: string;
			last_seen: string;
			label: string | null;
			legitimate: number;
			asn: string | null;
			country: string | null;
		}>;
		return rows;
	}

	async setSourceLegitimate(
		source_ip: string,
		legitimate: boolean,
		notes: string | null = null,
	) {
		this.ctx.storage.sql.exec(
			`INSERT INTO dmarc_sources (source_ip, legitimate, notes)
			 VALUES (?1, ?2, ?3)
			 ON CONFLICT(source_ip) DO UPDATE SET
			   legitimate = excluded.legitimate,
			   notes = CASE WHEN excluded.notes IS NOT NULL THEN excluded.notes ELSE dmarc_sources.notes END`,
			source_ip,
			legitimate ? 1 : 0,
			notes,
		);
	}

	async getDmarcAlignmentTotals(domain: string, sinceIso: string) {
		const row = [
			...this.ctx.storage.sql.exec(
				`SELECT
				   COALESCE(SUM(r.count), 0) as total,
				   COALESCE(SUM(CASE WHEN r.dkim_result = 'pass' OR r.spf_result = 'pass' THEN r.count ELSE 0 END), 0) as aligned
				 FROM dmarc_records r
				 JOIN dmarc_reports rep ON rep.id = r.report_id
				 WHERE rep.domain = ?1 AND rep.received_at >= ?2`,
				domain,
				sinceIso,
			),
		][0] as { total: number | null; aligned: number | null } | undefined;
		return {
			aligned: Number(row?.aligned ?? 0) || 0,
			total: Number(row?.total ?? 0) || 0,
		};
	}

	async getDmarcRollup(sinceIso: string) {
		const rows = [
			...this.ctx.storage.sql.exec(
				`SELECT
				   rep.domain,
				   SUM(r.count) as total,
				   SUM(CASE WHEN r.dkim_result = 'pass' OR r.spf_result = 'pass' THEN r.count ELSE 0 END) as aligned,
				   SUM(CASE WHEN r.disposition = 'quarantine' OR r.disposition = 'reject' THEN r.count ELSE 0 END) as failing
				 FROM dmarc_records r
				 JOIN dmarc_reports rep ON rep.id = r.report_id
				 WHERE rep.received_at >= ?1
				 GROUP BY rep.domain
				 ORDER BY (SUM(r.count) - SUM(CASE WHEN r.dkim_result = 'pass' OR r.spf_result = 'pass' THEN r.count ELSE 0 END)) DESC, SUM(r.count) DESC
				 LIMIT 100`,
				sinceIso,
			),
		] as Array<{
			domain: string;
			total: number;
			aligned: number;
			failing: number;
		}>;
		return rows;
	}

	/**
	 * Daily time-series of aligned vs failing DMARC message counts for a domain.
	 *
	 * Aligned = dkim_result='pass' OR spf_result='pass' (consistent with
	 * getDmarcAlignmentTotals). Returns one row per day that has data in the
	 * window; days with no reports are absent (callers treat them as zero).
	 */
	async getDmarcTimeSeries(
		domain: string,
		sinceIso: string,
	): Promise<{ day: string; aligned: number; failing: number }[]> {
		const rows = [
			...this.ctx.storage.sql.exec(
				`SELECT
				   date(rep.received_at) as day,
				   COALESCE(SUM(CASE WHEN rec.dkim_result = 'pass' OR rec.spf_result = 'pass' THEN rec.count ELSE 0 END), 0) as aligned,
				   COALESCE(SUM(CASE WHEN rec.dkim_result != 'pass' AND rec.spf_result != 'pass' THEN rec.count ELSE 0 END), 0) as failing
				 FROM dmarc_records rec
				 JOIN dmarc_reports rep ON rec.report_id = rep.id
				 WHERE rep.domain = ?1 AND rep.received_at >= ?2
				 GROUP BY date(rep.received_at)
				 ORDER BY day`,
				domain,
				sinceIso,
			),
		] as Array<{ day: string; aligned: number | null; failing: number | null }>;
		return rows.map((r) => ({
			day: r.day,
			aligned: Number(r.aligned ?? 0) || 0,
			failing: Number(r.failing ?? 0) || 0,
		}));
	}

	// ── TLS-RPT (RFC 8460 inbound report ingestion) ───────────────────

	async insertTlsRptReport(
		report: {
			id: string;
			received_at: string;
			org_name: string | null;
			report_id: string | null;
			domain: string;
			date_range_begin: string | null;
			date_range_end: string | null;
			contact_info: string | null;
			raw_r2_key: string | null;
		},
		records: Array<{
			id: string;
			policy_type: string | null;
			policy_domain: string | null;
			sending_mta_ip: string | null;
			receiving_mx_hostname: string | null;
			result_type: string | null;
			successful_session_count: number;
			failed_session_count: number;
		}>,
	) {
		this.db.insert(schema.tlsrptReports).values(report).run();
		if (records.length > 0) {
			this.db
				.insert(schema.tlsrptRecords)
				.values(records.map((r) => ({ ...r, report_id: report.id })))
				.run();
		}
	}

	async listTlsRptReports(
		options: { domain?: string; limit?: number; offset?: number } = {},
	) {
		const limit = Math.min(Math.max(options.limit ?? 50, 1), 200);
		const offset = Math.max(options.offset ?? 0, 0);
		const conditions: SQL[] = [];
		if (options.domain)
			conditions.push(eq(schema.tlsrptReports.domain, options.domain));
		return this.db
			.select()
			.from(schema.tlsrptReports)
			.where(conditions.length > 0 ? and(...conditions) : undefined)
			.orderBy(desc(schema.tlsrptReports.received_at))
			.limit(limit)
			.offset(offset)
			.all();
	}

	async getTlsRptRecords(reportId: string) {
		return this.db
			.select()
			.from(schema.tlsrptRecords)
			.where(eq(schema.tlsrptRecords.report_id, reportId))
			.all();
	}

	async getTlsRptSummary(domain: string) {
		return this.db
			.select({
				sending_mta_ip: schema.tlsrptRecords.sending_mta_ip,
				receiving_mx_hostname: schema.tlsrptRecords.receiving_mx_hostname,
				successful_session_count:
					sql<number>`COALESCE(SUM(${schema.tlsrptRecords.successful_session_count}), 0)`.mapWith(
						Number,
					),
				failed_session_count:
					sql<number>`COALESCE(SUM(${schema.tlsrptRecords.failed_session_count}), 0)`.mapWith(
						Number,
					),
				first_seen:
					sql<string>`MIN(${schema.tlsrptReports.received_at})`.mapWith(String),
				last_seen:
					sql<string>`MAX(${schema.tlsrptReports.received_at})`.mapWith(String),
			})
			.from(schema.tlsrptRecords)
			.innerJoin(
				schema.tlsrptReports,
				eq(schema.tlsrptReports.id, schema.tlsrptRecords.report_id),
			)
			.where(eq(schema.tlsrptReports.domain, domain))
			.groupBy(
				schema.tlsrptRecords.sending_mta_ip,
				schema.tlsrptRecords.receiving_mx_hostname,
			)
			.orderBy(
				sql`SUM(${schema.tlsrptRecords.failed_session_count}) DESC`,
				sql`SUM(${schema.tlsrptRecords.successful_session_count}) DESC`,
			)
			.limit(200)
			.all();
	}

	async getTlsRptFailureRollup(domain: string) {
		return this.db
			.select({
				result_type: schema.tlsrptRecords.result_type,
				failed_session_count:
					sql<number>`COALESCE(SUM(${schema.tlsrptRecords.failed_session_count}), 0)`.mapWith(
						Number,
					),
			})
			.from(schema.tlsrptRecords)
			.innerJoin(
				schema.tlsrptReports,
				eq(schema.tlsrptReports.id, schema.tlsrptRecords.report_id),
			)
			.where(
				and(
					eq(schema.tlsrptReports.domain, domain),
					sql`${schema.tlsrptRecords.result_type} IS NOT NULL`,
				),
			)
			.groupBy(schema.tlsrptRecords.result_type)
			.orderBy(sql`SUM(${schema.tlsrptRecords.failed_session_count}) DESC`)
			.all();
	}

	async recordDkimSelectorsObserved(
		observations: ReadonlyArray<{ domain: string; selector: string }>,
		opts: { now?: string } = {},
	): Promise<void> {
		if (observations.length === 0) return;
		const nowIso = opts.now ?? new Date().toISOString();
		const cutoffIso = dkimObservationCutoffIso(nowIso);

		const seen = new Set<string>();
		for (const obs of observations) {
			if (!obs?.domain || !obs?.selector) continue;
			const domain = obs.domain.toLowerCase();
			const selector = obs.selector.toLowerCase();
			const key = `${domain}|${selector}`;
			if (seen.has(key)) continue;
			seen.add(key);
			this.ctx.storage.sql.exec(
				`INSERT INTO dkim_selectors_observed (domain, selector, last_seen_iso)
				 VALUES (?1, ?2, ?3)
				 ON CONFLICT(domain, selector) DO UPDATE SET last_seen_iso = ?3`,
				domain,
				selector,
				nowIso,
			);
		}

		this.ctx.storage.sql.exec(
			`DELETE FROM dkim_selectors_observed WHERE last_seen_iso < ?1`,
			cutoffIso,
		);
	}

	async getDkimSelectorsObserved(
		domain: string,
		opts: { now?: string } = {},
	): Promise<string[]> {
		if (!domain || typeof domain !== "string") return [];
		const nowIso = opts.now ?? new Date().toISOString();
		const cutoffIso = dkimObservationCutoffIso(nowIso);
		const rows = [
			...this.ctx.storage.sql.exec(
				`SELECT selector FROM dkim_selectors_observed
				 WHERE domain = ?1 AND last_seen_iso >= ?2
				 ORDER BY selector ASC`,
				domain.toLowerCase(),
				cutoffIso,
			),
		] as Array<{ selector: string }>;
		return rows.map((r) => r.selector);
	}

	async getDashboardSummary(opts: { now?: string } = {}) {
		const nowIso = opts.now ?? new Date().toISOString();
		const nowMs = Date.parse(nowIso);
		const dayAgoIso = new Date(nowMs - 24 * 60 * 60 * 1000).toISOString();
		const weekAgoIso = new Date(nowMs - 7 * 24 * 60 * 60 * 1000).toISOString();

		const threatsBlocked = (
			this.db
				.select({ count: sql<number>`COUNT(*)` })
				.from(schema.cases)
				.where(
					and(
						eq(schema.cases.status, "closed-tp"),
						sql`${schema.cases.updated_at} >= ${dayAgoIso}`,
					),
				)
				.get() ?? { count: 0 }
		).count;

		const threatsBlocked7d = (
			this.db
				.select({ count: sql<number>`COUNT(*)` })
				.from(schema.cases)
				.where(
					and(
						eq(schema.cases.status, "closed-tp"),
						sql`${schema.cases.updated_at} >= ${weekAgoIso}`,
					),
				)
				.get() ?? { count: 0 }
		).count;

		const openCases = (
			this.db
				.select({ count: sql<number>`COUNT(*)` })
				.from(schema.cases)
				.where(eq(schema.cases.status, "open"))
				.get() ?? { count: 0 }
		).count;

		const hubContributions = (
			this.db
				.select({ count: sql<number>`COUNT(*)` })
				.from(schema.cases)
				.where(
					and(
						eq(schema.cases.shared_to_hub, 1),
						sql`${schema.cases.updated_at} >= ${dayAgoIso}`,
					),
				)
				.get() ?? { count: 0 }
		).count;

		const scanStatusRows = this.db
			.select({
				status: schema.emails.deep_scan_status,
				count: sql<number>`COUNT(*)`,
			})
			.from(schema.emails)
			.where(sql`${schema.emails.date} >= ${dayAgoIso}`)
			.groupBy(schema.emails.deep_scan_status)
			.all();
		const completed =
			scanStatusRows.find((r) => r.status === "completed")?.count ?? 0;
		const failed =
			scanStatusRows.find((r) => r.status === "failed")?.count ?? 0;

		const verdictRows = this.db
			.select({
				date: schema.emails.date,
				security_verdict: schema.emails.security_verdict,
			})
			.from(schema.emails)
			.where(sql`${schema.emails.date} >= ${dayAgoIso}`)
			.all();

		const verdictRows7d = this.db
			.select({
				date: schema.emails.date,
				security_verdict: schema.emails.security_verdict,
			})
			.from(schema.emails)
			.where(sql`${schema.emails.date} >= ${weekAgoIso}`)
			.all();
		const verdictMix7d = computeVerdictMix(verdictRows7d);

		const MAX_THREAT_SAMPLES_PER_LABEL = 5;
		const threatSampleSource = this.db
			.select({
				id: schema.emails.id,
				subject: schema.emails.subject,
				sender: schema.emails.sender,
				security_verdict: schema.emails.security_verdict,
			})
			.from(schema.emails)
			.where(
				and(
					sql`${schema.emails.date} >= ${dayAgoIso}`,
					sql`${schema.emails.security_verdict} IS NOT NULL`,
				),
			)
			.orderBy(desc(schema.emails.date))
			.limit(200)
			.all();

		const topThreatSamples: Record<
			string,
			{ emailId: string; subject: string; sender: string }[]
		> = {};
		for (const row of threatSampleSource) {
			if (!row.security_verdict) continue;
			let parsed: { action?: unknown; classification?: { label?: unknown } };
			try {
				parsed = JSON.parse(row.security_verdict);
			} catch {
				continue;
			}
			if (
				parsed.action !== "tag" &&
				parsed.action !== "quarantine" &&
				parsed.action !== "block"
			) {
				continue;
			}
			const label = parsed.classification?.label;
			if (typeof label !== "string" || label === "safe") continue;
			const list = (topThreatSamples[label] ??= []);
			if (list.length < MAX_THREAT_SAMPLES_PER_LABEL) {
				list.push({
					emailId: String(row.id ?? ""),
					subject: row.subject ?? "",
					sender: row.sender ?? "",
				});
			}
		}

		const recentCases = this.db
			.select({
				id: schema.cases.id,
				title: schema.cases.title,
				status: schema.cases.status,
				updated_at: schema.cases.updated_at,
			})
			.from(schema.cases)
			.orderBy(desc(schema.cases.updated_at))
			.limit(5)
			.all();

		const pipelineDurationsMs = await this.getPipelineDurations24h({
			now: nowIso,
		});

		return {
			now: nowIso,
			threatsBlocked,
			threatsBlocked7d,
			openCases,
			pendingSendRequests: _countPendingSendRequestsImpl(this.#sendRequestSql()),
			hubContributions,
			pipelineScan: { completed, failed },
			pipelineDurationsMs,
			verdictRows,
			verdictMix7d,
			topThreatSamples,
			recentCases,
		};
	}

	// ── DMARC RUF forensic-report methods (issue #171) ──────────────────────

	async insertDmarcRufRecord(record: {
		id: string;
		received_at: string;
		original_mail_from: string | null;
		source_ip: string | null;
		failure_type: string | null;
		reported_domain: string | null;
		feedback_type: string | null;
		auth_results: string | null;
		original_headers: string | null;
	}): Promise<void> {
		this.db.insert(schema.dmarcRufRecords).values(record).run();
	}

	/** Count RUF records received since `sinceIso` — used for rate-limit checks. */
	async countDmarcRufRecordsSince(sinceIso: string): Promise<number> {
		const rows = this.db
			.select({ count: sql<number>`COUNT(*)`.mapWith(Number) })
			.from(schema.dmarcRufRecords)
			.where(sql`${schema.dmarcRufRecords.received_at} >= ${sinceIso}`)
			.all();
		return rows[0]?.count ?? 0;
	}

	// ── Yaramail sidecar results (issue #257) ────────────────────────────────

	/**
	 * Persist the raw YARA match results returned by the sidecar callback.
	 * One row per email — if the sidecar calls back twice for the same email,
	 * the later result wins (INSERT OR REPLACE semantics).
	 */
	async insertYaraScanResult(
		emailId: string,
		resultsJson: string,
		scannedAt: number,
	): Promise<void> {
		this.ctx.storage.sql.exec(
			`INSERT OR REPLACE INTO yaramail_scan_results (email_id, results, scanned_at)
			 VALUES (?1, ?2, ?3)`,
			emailId,
			resultsJson,
			scannedAt,
		);
	}

	/**
	 * Apply a YARA score delta to the email's `security_score`.
	 *
	 * Rules:
	 *  - Never downgrades: if the stored score is already >= current + delta,
	 *    the column is left unchanged.
	 *  - Total is capped at 100.
	 *  - Also upserts a row into `yaramail_scan_results` so the result is
	 *    always persisted even when the score doesn't change.
	 *
	 * @param emailId    The email whose score is being updated.
	 * @param scoreDelta The bounded delta from computeYaraScoreDelta (0–30).
	 */
	async applyYaraSignal(emailId: string, scoreDelta: number): Promise<void> {
		// Store the scan result first (empty match list placeholder; the
		// route handler records the full JSON separately via insertYaraScanResult
		// before calling this method, or callers can call this standalone).
		const now = Math.floor(Date.now() / 1000);

		// Read current score
		const row = this.db
			.select({ security_score: schema.emails.security_score })
			.from(schema.emails)
			.where(eq(schema.emails.id, emailId))
			.get();

		if (!row) return; // email not found — no-op

		const currentScore = row.security_score ?? 0;
		const newScore = Math.min(100, currentScore + scoreDelta);

		// Never downgrade
		if (newScore <= currentScore) return;

		this.db
			.update(schema.emails)
			.set({ security_score: newScore })
			.where(eq(schema.emails.id, emailId))
			.run();

		// Ensure a yaramail_scan_results row exists (upsert preserves existing
		// results JSON if insertYaraScanResult was already called).
		this.ctx.storage.sql.exec(
			`INSERT OR IGNORE INTO yaramail_scan_results (email_id, results, scanned_at)
			 VALUES (?1, '[]', ?2)`,
			emailId,
			now,
		);
	}

	// ── Confirmation-token single-use consume (issue #461) ───────────────────

	/**
	 * Atomically consume a jti. Returns true if the jti was newly inserted
	 * (this call wins the race), false if it was already consumed.
	 *
	 * INSERT OR IGNORE on a PRIMARY KEY is an atomic test-and-set in DO SQLite:
	 * the DO serializes all JS execution, so only one caller's INSERT writes.
	 *
	 * rowsWritten counts index rows too: `jti TEXT PRIMARY KEY` carries an
	 * implicit unique index, so a successful insert reports rowsWritten === 2
	 * (measured against workerd). An ignored duplicate reports 0 — so the
	 * consume test is "wrote anything", NOT `=== 1`, which rejected every
	 * legitimate consume and 401'd all Tier ≥ 1 sends.
	 */
	async consumeJti(jti: string): Promise<boolean> {
		const cursor = this.ctx.storage.sql.exec(
			`INSERT OR IGNORE INTO consumed_jti (jti) VALUES (?1)`,
			jti,
		);
		return cursor.rowsWritten > 0;
	}

	// ── Send requests (#790) ─────────────────────────────────────────

	/** Expire old requests, delete their attachments, and hand back the SQL handle. */
	#sendRequestSql(): SqlLike {
		const sql = this.ctx.storage.sql as SqlLike;
		const expired = _sweepSendRequestsImpl(sql, Date.now());
		const keys = expired.flatMap((r) =>
			r.attachments.map((a) => attachmentObjectKey(r.id, a.id, a.filename)),
		);
		if (keys.length > 0) {
			this.ctx.waitUntil(
				this.env.BUCKET.delete(keys).catch((e: Error) =>
					console.error("send request attachment cleanup failed:", e.message),
				),
			);
		}
		return sql;
	}

	async sendRequestLimit(): Promise<string | null> {
		return _sendRequestLimitImpl(this.#sendRequestSql(), Date.now());
	}

	async createSendRequest(message: SendRequestMessage) {
		return _createSendRequestImpl(this.#sendRequestSql(), message, Date.now());
	}

	async findPendingSendRequest(dedupeKey: string) {
		return _findPendingSendRequestImpl(this.#sendRequestSql(), dedupeKey);
	}

	async getSendRequest(id: string) {
		return _getSendRequestImpl(this.#sendRequestSql(), id);
	}

	async listSendRequests() {
		return _listSendRequestsImpl(this.#sendRequestSql());
	}

	async decideSendRequest(id: string, decision: Parameters<typeof _decideSendRequestImpl>[2]) {
		return _decideSendRequestImpl(this.#sendRequestSql(), id, decision, Date.now());
	}

	async finishSendRequest(id: string, result: Parameters<typeof _finishSendRequestImpl>[2]) {
		_finishSendRequestImpl(this.ctx.storage.sql as SqlLike, id, result);
	}

	// The next two save the email before they close the request, because closing
	// it drops the text. Neither waits on I/O, so nothing runs in between.

	/** Put a delivered request in Sent. Safe to call again. */
	async recordSentRequest(id: string, email: EmailData, attachments: AttachmentData[]) {
		const sql = this.ctx.storage.sql as SqlLike;
		if (_getSendRequestImpl(sql, id)?.status === "sent") return;
		await this.createEmail(Folders.SENT, email, attachments);
		_finishSendRequestImpl(sql, id, { status: "sent" });
	}

	/** Turn a pending request into a draft. False when it was already decided. */
	async moveSendRequestToDrafts(id: string, by: string, draft: EmailData): Promise<boolean> {
		const sql = this.#sendRequestSql();
		if (_getSendRequestImpl(sql, id)?.status !== "pending") return false;
		await this.createEmail(Folders.DRAFT, draft, []);
		return _decideSendRequestImpl(sql, id, { status: "edited", by }, Date.now());
	}

	// ── Follow-ups and the agent log ─────────────────────────────────

	/** One mailbox's part of the Today page. */
	async getToday(auto: boolean, actionsSinceMs: number) {
		const sql = this.ctx.storage.sql as SqlLike;
		const { now, later } = _listFollowUpsImpl(sql, Date.now(), auto);
		const unread = [
			...sql.exec<{ n: number }>(`SELECT COUNT(*) AS n FROM emails WHERE folder_id = ?1 AND read = 0`, Folders.INBOX),
		][0];
		return {
			now,
			later,
			unread: Number(unread?.n ?? 0),
			approvals: _listSendRequestsImpl(this.#sendRequestSql())
				.filter((r) => r.status === "pending")
				.map(({ id, subject, to, createdAt }) => ({ id, subject, to: [to].flat(), created_at: createdAt })),
			actions: _listAgentActionsImpl(sql, actionsSinceMs),
		};
	}

	async listFollowUps(auto: boolean) {
		return _listFollowUpsImpl(this.ctx.storage.sql as SqlLike, Date.now(), auto);
	}

	async getFollowUp(threadId: string) {
		return _getFollowUpImpl(this.ctx.storage.sql as SqlLike, threadId);
	}

	/** `mailboxId` is kept for the alarm, which can't know which mailbox it runs for. */
	async setFollowUp(mailboxId: string, threadId: string, input: FollowUpInput, by: FollowUpSetter): Promise<boolean> {
		const sql = this.ctx.storage.sql as SqlLike;
		const previousFollowUp = _getFollowUpImpl(sql, threadId);
		const now = Date.now();
		if (!_setFollowUpImpl(sql, threadId, input, by, now)) return false;
		if (by.agent) {
			_recordAgentActionImpl(sql, { actor: by.name, action: "follow_up", threadId, detail: input.state, previousFollowUp }, now);
		}
		await this.ctx.storage.put("mailbox_id", mailboxId);
		await this.#scheduleReminder();
		return true;
	}

	/** Which agent is answering a conversation, see claims.ts. */
	async getClaim(threadId: string) {
		return _getClaimImpl(this.ctx.storage.sql as SqlLike, threadId, Date.now());
	}

	async claimConversation(targets: ClaimTarget[], agent: string): Promise<ClaimResult> {
		return _claimImpl(this.ctx.storage.sql as SqlLike, targets, agent, Date.now());
	}

	async releaseClaim(threadId: string, agent: string): Promise<boolean> {
		return _releaseClaimImpl(this.ctx.storage.sql as SqlLike, threadId, agent, Date.now());
	}

	async clearClaim(threadId: string): Promise<void> {
		_clearClaimImpl(this.ctx.storage.sql as SqlLike, threadId);
	}

	async getActionTarget(emailId: string) {
		return _getActionTargetImpl(this.ctx.storage.sql as SqlLike, emailId);
	}

	async recordAgentAction(action: NewAgentAction): Promise<void> {
		_recordAgentActionImpl(this.ctx.storage.sql as SqlLike, action, Date.now());
	}

	async undoAgentAction(id: number): Promise<boolean> {
		const undone = _undoAgentActionImpl(this.ctx.storage.sql as SqlLike, id);
		if (undone) await this.#scheduleReminder();
		return undone;
	}

	async #scheduleReminder(): Promise<void> {
		const due = _nextFollowUpDueImpl(this.ctx.storage.sql as SqlLike);
		if (due === null) await this.ctx.storage.deleteAlarm();
		else await this.ctx.storage.setAlarm(due);
	}

	/** Runs when a follow-up is due. */
	async alarm(): Promise<void> {
		const due = _takeDueFollowUpsImpl(this.ctx.storage.sql as SqlLike, Date.now());
		await this.#scheduleReminder();
		const mailboxId = await this.ctx.storage.get<string>("mailbox_id");
		if (due.length === 0 || !mailboxId) return;
		await pushDueFollowUps(this.env, this.env.MAILBOX.get(this.ctx.id), mailboxId, due);
	}

	// ── Push notifications ───────────────────────────────────────────

	async savePushDevice(device: PushDevice) {
		_savePushDeviceImpl(this.ctx.storage.sql as SqlLike, device, Date.now());
	}

	async listPushDevices() {
		return _listPushDevicesImpl(this.ctx.storage.sql as SqlLike, Date.now());
	}

	async refreshPushDevices(email: string, groups: string[], endpoint: string | null) {
		_refreshPushDevicesImpl(this.ctx.storage.sql as SqlLike, email, groups, endpoint, Date.now());
	}

	async deletePushDevice(endpoint: string) {
		_deletePushDeviceImpl(this.ctx.storage.sql as SqlLike, endpoint);
	}

	/** List RUF records, optionally filtered by domain. Newest first, max 200. */
	async listDmarcRufRecords(
		options: { domain?: string; limit?: number; offset?: number } = {},
	) {
		const limit = Math.min(Math.max(options.limit ?? 50, 1), 200);
		const offset = Math.max(options.offset ?? 0, 0);
		const conditions = options.domain
			? [eq(schema.dmarcRufRecords.reported_domain, options.domain)]
			: [];
		return this.db
			.select()
			.from(schema.dmarcRufRecords)
			.where(conditions.length > 0 ? and(...conditions) : undefined)
			.orderBy(desc(schema.dmarcRufRecords.received_at))
			.limit(limit)
			.offset(offset)
			.all();
	}
}

/**
 * Returns true when `senderAddress` is an exact member of the comma-separated
 * GROUP_CONCAT participant lists produced by `findThreadBySubject`'s SQL query.
 * Exported for unit testing the exact-address (non-substring) invariant.
 */
export function _isKnownParticipant(
	senders: string,
	recipients: string,
	senderAddress: string,
): boolean {
	const participantSet = new Set(
		[...senders.split(","), ...recipients.split(",")]
			.map((a) => a.trim())
			.filter(Boolean),
	);
	return participantSet.has(senderAddress);
}
