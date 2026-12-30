// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

/**
 * Send requests (#790): an MCP client asks to send mail, a person approves or
 * denies it in the app. The message is fixed here at request time, so what the
 * person reads is what goes out. Approval runs the normal send-risk gate and
 * always needs a WebAuthn step-up token, which no MCP tool can mint.
 */

import { sendEmail } from "../email-sender";
import { assignedMessageId } from "./message-id";
import type { MailboxDO } from "../durableObject";
import type { SendRequest } from "../durableObject/send-requests";
import { looksLikeHtml } from "../../shared/html-text";
import type { SendRisk } from "../security/send-risk";
import type { Env } from "../types";
import { verifyDraft } from "./ai";
import { MAX_ATTACHMENTS_PER_EMAIL, attachmentObjectKey, storeAttachments, type StoredAttachment } from "./attachments";
import { computePayloadHash } from "./confirm-token";
import {
	buildQuotedReplyBlock,
	buildReferencesChain,
	buildThreadingHeaders,
	generateMessageId,
	getMailboxStub,
	textToHtml,
} from "./email-helpers";
import { resolveMailboxSettings } from "./mailbox-settings";
import { dispatchSendRequestNotification } from "./new-email-notify";
import { pushSendRequest } from "./push-notify";
import { resolveNewEmailWebhook } from "./new-email-webhook-policy";
import type { EmailFull } from "./schemas";
import type { AlertExecutionContext } from "./security-alert";
import { checkSendRequestBody } from "./send-request-body";
import { assessSendRisk } from "./send-risk-assess";
import { enforceSendRiskConfirmation, sendRiskRecord } from "./send-risk-gate";
import type { ToolAttachment } from "./tools";

type Stub = DurableObjectStub<MailboxDO>;

/** A row in the mailbox DO can hold about 2 MB. */
const MAX_BODY_CHARS = 500_000;

/** The approval page, or null when the deployment has no RP_ORIGIN. */
export function sendRequestUrl(env: Pick<Env, "RP_ORIGIN">, mailboxId: string, requestId: string): string | null {
	if (!env.RP_ORIGIN) return null;
	return `${env.RP_ORIGIN}/mailbox/${encodeURIComponent(mailboxId)}/send-requests/${encodeURIComponent(requestId)}`;
}

function list(field: string | string[] | null | undefined): string[] {
	if (!field) return [];
	return Array.isArray(field) ? field : [field];
}

/** Identifies what the client asked for, file contents included, before anything rewrites it. */
async function dedupeKeyFor(input: SendRequestInput): Promise<string> {
	const files = (input.attachments ?? []).map((a) => JSON.stringify([a.filename, a.type, a.content]));
	return computePayloadHash(
		input.to,
		input.subject,
		JSON.stringify([input.originalEmailId ?? null, input.bodyHtml]),
		files,
		input.cc,
		input.bcc,
	);
}

export async function deleteRequestAttachments(env: Pick<Env, "BUCKET">, request: Pick<SendRequest, "id" | "attachments">) {
	if (request.attachments.length === 0) return;
	await env.BUCKET.delete(
		request.attachments.map((a) => attachmentObjectKey(request.id, a.id, a.filename)),
	).catch((e: Error) => console.error("send request attachment cleanup failed:", e.message));
}

export interface SendRequestInput {
	to: string | string[];
	cc?: string | string[];
	bcc?: string | string[];
	subject: string;
	bodyHtml: string;
	attachments?: ToolAttachment[];
	/** Set for a reply. */
	originalEmailId?: string;
	requestedBy: string | null;
	/** The agent that wrote a reply. */
	agent?: string;
	/** The AI that wrote the mail, for people to read. */
	draftedBy?: string;
}

export type SendRequestResult =
	| {
			status: "pending_approval";
			requestId: string;
			approvalUrl: string | null;
			expiresAt: string;
			risk?: SendRisk;
			message: string;
	  }
	| { error: string };

function pendingResult(env: Env, mailboxId: string, requestId: string, expiresAt: number): SendRequestResult {
	const approvalUrl = sendRequestUrl(env, mailboxId, requestId);
	return {
		status: "pending_approval",
		requestId,
		approvalUrl,
		expiresAt: new Date(expiresAt).toISOString(),
		message:
			"Nothing has been sent. A person with access to the mailbox has to approve this email in PhishSOC" +
			(approvalUrl ? ", at approvalUrl" : "") +
			". Use get_send_request to see what they decided. Don't ask again for the same email.",
	};
}

/** Store the exact message for a person to approve, and tell them about it. */
export async function requestSend(
	env: Env,
	ctx: Pick<AlertExecutionContext, "waitUntil"> | undefined,
	mailboxId: string,
	input: SendRequestInput,
): Promise<SendRequestResult> {
	const stub = getMailboxStub(env, mailboxId);
	const dedupeKey = await dedupeKeyFor(input);
	const existing = await stub.findPendingSendRequest(dedupeKey);
	if (existing) return pendingResult(env, mailboxId, existing.id, existing.expiresAt);
	const limit = await stub.sendRequestLimit();
	if (limit) return { error: limit };
	if ((input.attachments?.length ?? 0) > MAX_ATTACHMENTS_PER_EMAIL) {
		return { error: `Too many attachments (max ${MAX_ATTACHMENTS_PER_EMAIL}).` };
	}

	const asked = checkSendRequestBody(input.bodyHtml);
	if (!asked.ok) return { error: asked.error };

	const fromDomain = mailboxId.split("@")[1];
	if (!fromDomain) return { error: "Invalid mailbox email address" };
	const { messageId: id } = generateMessageId(fromDomain);

	const settings = await resolveMailboxSettings(env, mailboxId);
	let body = await verifyDraft(env.AI, input.bodyHtml, { model: settings.draftVerifierModel });
	if (!body) return { error: "Draft verification failed. Nothing was sent. Please try again." };
	// Without a tag, the approval page would read it as text and the recipient as HTML.
	if (!looksLikeHtml(body)) body = textToHtml(body);

	let threading: { inReplyTo: string | null; references: string[]; threadId: string } = {
		inReplyTo: null,
		references: [],
		threadId: id,
	};
	if (input.originalEmailId) {
		const original = (await stub.getEmail(input.originalEmailId)) as EmailFull | null;
		if (!original) return { error: "Original email not found" };
		const chain = buildReferencesChain(original);
		threading = { inReplyTo: chain.originalMsgId, references: chain.references, threadId: chain.threadId };
		body += buildQuotedReplyBlock({
			date: original.date,
			sender: original.sender || list(input.to).join(", "),
			body: original.body ?? undefined,
		});
	}
	if (body.length > MAX_BODY_CHARS) return { error: "The email is too long to hold for approval. Nothing was sent." };
	// Again, because the verifier and the quote have changed it since.
	const final = checkSendRequestBody(body);
	if (!final.ok) return { error: final.error };

	let attachments: StoredAttachment[];
	try {
		// Check every file decodes before writing any of them.
		for (const a of input.attachments ?? []) atob(a.content);
		attachments = await storeAttachments(
			env.BUCKET,
			id,
			// The send gate trims names before it hashes them, so store them trimmed.
			input.attachments?.map((a) => ({
				...a,
				filename: a.filename.trim(),
				disposition: a.disposition ?? "attachment",
			})),
		);
	} catch (e) {
		console.error("send request attachments failed:", (e as Error).message);
		return { error: "An attachment could not be read. Each one must be base64. Nothing was sent." };
	}

	const created = await stub.createSendRequest({
		id,
		to: input.to,
		cc: input.cc ?? null,
		bcc: input.bcc ?? null,
		subject: input.subject,
		body,
		attachments,
		originalRef: input.originalEmailId ?? null,
		...threading,
		dedupeKey,
		requestedBy: input.requestedBy,
		...(input.agent ? { agent: input.agent } : {}),
		...(input.draftedBy ? { draftedBy: input.draftedBy } : {}),
	});
	if (!created.ok || created.existed) {
		await deleteRequestAttachments(env, { id, attachments });
		return created.ok
			? pendingResult(env, mailboxId, created.id, created.expiresAt)
			: { error: created.error };
	}

	// Not Bcc: people who can't open the mailbox may read the webhook's channel.
	const to = [...list(input.to), ...list(input.cc)];
	dispatchSendRequestNotification(
		env,
		ctx,
		{
			mailboxId,
			requestId: id,
			to,
			url: sendRequestUrl(env, mailboxId, id),
		},
		resolveNewEmailWebhook(settings),
	);
	const pushed = pushSendRequest(env, stub, { mailboxId, requestId: id, to });
	ctx?.waitUntil(pushed);
	return pendingResult(env, mailboxId, id, created.expiresAt);
}

/** What the send-risk gate sees for a stored request. */
function riskInput(mailboxId: string, request: SendRequest) {
	return {
		mailboxId,
		to: request.to,
		cc: request.cc,
		bcc: request.bcc,
		subject: request.subject,
		body: request.body,
		attachments: request.attachments.map((a) => ({ filename: a.filename })),
		originalRef: request.originalRef,
		// Never `createdBy: "agent"`. That bump makes a person look twice at a
		// draft they may not have read closely; the approval page is that look.
		channel: "mcp" as const,
	};
}

/** Current send risk, with the classifier's full time budget so approval can reuse the verdict. */
export function assessSendRequest(env: Env, stub: Stub, mailboxId: string, request: SendRequest): Promise<SendRisk> {
	return assessSendRisk(env, stub, { ...riskInput(mailboxId, request), phase: "preflight" });
}

function toBase64(bytes: Uint8Array): string {
	let bin = "";
	for (let i = 0; i < bytes.length; i += 0x8000) {
		bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
	}
	return btoa(bin);
}

/** SENT rows keep recipients as one lowercased string. */
function joined(field: string | string[] | null): string | null {
	return field ? list(field).join(", ").toLowerCase() : null;
}

const NOT_PENDING = { status: 409, body: { error: "This request has already been decided or has expired." } } as const;

export type ApproveResult =
	| { status: 200; body: { status: "sent"; emailId: string } }
	| { status: 401 | 409 | 429 | 500 | 502; body: { error: string; risk?: SendRisk } };

/**
 * Send a stored request, at most once. The caller has already checked that
 * `approver` is an interactive Access identity with access to the mailbox.
 */
export async function approveSendRequest(
	env: Env,
	stub: Stub,
	mailboxId: string,
	request: SendRequest,
	approver: string,
	confirmationToken: string | undefined,
): Promise<ApproveResult> {
	if (request.status !== "pending") return NOT_PENDING;
	const rateLimitError = await stub.checkSendRateLimit();
	if (rateLimitError) return { status: 429, body: { error: rateLimitError } };

	// Read the files first: a missing one must not use up the request.
	const files: { content: string; filename: string; type: string; disposition: "attachment" | "inline" }[] = [];
	for (const a of request.attachments) {
		const obj = await env.BUCKET.get(attachmentObjectKey(request.id, a.id, a.filename));
		if (!obj) return { status: 500, body: { error: `Attachment "${a.filename}" is missing. Nothing was sent.` } };
		files.push({
			content: toBase64(new Uint8Array(await obj.arrayBuffer())),
			filename: a.filename,
			type: a.mimetype,
			disposition: a.disposition === "inline" ? "inline" : "attachment",
		});
	}

	const gate = await enforceSendRiskConfirmation(
		env,
		confirmationToken,
		{ ...riskInput(mailboxId, request), alwaysConfirm: true },
		(jti) => stub.consumeJti(jti),
		stub,
	);
	if (!gate.ok) return { status: gate.status, body: gate.body };

	// From here only one caller continues, and the request can't be sent again.
	if (!(await stub.decideSendRequest(request.id, { status: "sending", by: approver }))) return NOT_PENDING;

	const { id } = request;
	let sent: Awaited<ReturnType<typeof sendEmail>>;
	try {
		sent = await sendEmail(env.EMAIL, {
			to: request.to,
			from: mailboxId,
			subject: request.subject,
			html: request.body,
			...(request.cc ? { cc: request.cc } : {}),
			...(request.bcc ? { bcc: request.bcc } : {}),
			...(files.length > 0 ? { attachments: files } : {}),
			...(request.inReplyTo ? { headers: buildThreadingHeaders(request.inReplyTo, request.references) } : {}),
		});
	} catch (e) {
		const error = `Failed to send: ${(e as Error).message}`;
		console.error("send request delivery failed:", (e as Error).message);
		await stub.finishSendRequest(id, { status: "failed", error });
		await deleteRequestAttachments(env, request);
		return { status: 502, body: { error } };
	}

	// The email is out. Nothing below may report it as unsent.
	const sentRow = {
		id,
		subject: request.subject,
		sender: mailboxId.toLowerCase(),
		recipient: joined(request.to) ?? "",
		cc: joined(request.cc),
		bcc: joined(request.bcc),
		date: new Date().toISOString(),
		body: request.body,
		in_reply_to: request.inReplyTo,
		email_references: request.references.length > 0 ? JSON.stringify(request.references) : null,
		thread_id: request.threadId,
		message_id: assignedMessageId(sent?.messageId) ?? `${id}@${mailboxId.split("@")[1]}`,
		created_by: "agent" as const,
		drafted_by: request.draftedBy ?? request.agent ?? null,
		send_risk: sendRiskRecord(gate, {
			requested_by: request.requestedBy,
			approved_by: approver,
			approved_at: new Date().toISOString(),
		}),
	};
	const record = () => stub.recordSentRequest(id, sentRow, request.attachments);
	try {
		await record().catch(record);
	} catch (e) {
		console.error(`send request ${id} was sent but not recorded:`, (e as Error).message);
		await stub
			.finishSendRequest(id, {
				status: "sent",
				error: "The email went out, but it could not be saved to the Sent folder.",
			})
			.catch((err: Error) => console.error("send request status not saved:", err.message));
	}
	return { status: 200, body: { status: "sent", emailId: id } };
}

/** What an MCP client may read about its request. */
export async function toolGetSendRequest(env: Env, mailboxId: string, requestId: string) {
	const request = await getMailboxStub(env, mailboxId).getSendRequest(requestId);
	if (!request) return { error: "Send request not found" };
	const iso = (ms: number | null) => (ms === null ? null : new Date(ms).toISOString());
	return {
		requestId: request.id,
		status: request.status,
		to: request.to,
		subject: request.subject,
		createdAt: iso(request.createdAt),
		expiresAt: iso(request.expiresAt),
		decidedAt: iso(request.decidedAt),
		...(request.status === "pending" ? { approvalUrl: sendRequestUrl(env, mailboxId, request.id) } : {}),
		...(request.denyReason ? { reason: request.denyReason } : {}),
		...(request.error ? { failure: request.error } : {}),
		...(request.status === "edited"
			? { note: "The person took this over as their own draft. Don't ask to send it again." }
			: {}),
		...(request.status === "sent" ? { emailId: request.id } : {}),
	};
}
