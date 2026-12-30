// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

/**
 * Send and preflight endpoints for issue #15 slice 3.
 * Mounted under `/api/v1/mailboxes/:mailboxId` in workers/index.ts.
 */

import { Hono } from "hono";
import { sendEmail } from "../email-sender";
import { saveAssignedMessageId } from "../lib/message-id";
import { storeAttachments } from "../lib/attachments";
import {
	validateSender,
	SenderValidationError,
	generateMessageId,
	buildThreadingHeaders,
} from "../lib/email-helpers";
import { parseSendEmailRequest } from "../lib/schemas";
import { enforceSendRiskConfirmation, sendRiskRecord } from "../lib/send-risk-gate";
import { assessSendRisk } from "../lib/send-risk-assess";
import { resolveAuthor, resolveCreatedByFromDraft } from "../lib/send-risk-draft";
import { requireMailbox, type MailboxContext } from "../lib/mailbox";
import { Folders } from "../../shared/folders";

export const sendEmailRoutes = new Hono<MailboxContext>();

sendEmailRoutes.use("*", requireMailbox);

sendEmailRoutes.post("/emails/preflight", async (c) => {
	const mailboxId = c.req.param("mailboxId")!;
	const parsed = parseSendEmailRequest(await c.req.json().catch(() => null));
	if (!parsed.ok) return c.json({ error: parsed.error }, 400);
	const { to, cc, bcc, subject, html, text, attachments, draft_id, in_reply_to } = parsed.data;
	const createdBy = await resolveCreatedByFromDraft(c.var.mailboxStub, draft_id);
	// Same assessment the send gate runs, so the tier shown matches the tier
	// enforced. `in_reply_to` names the message being replied to / forwarded
	// (email row id from the composer, or a Message-ID from API clients).
	const risk = await assessSendRisk(c.env, c.var.mailboxStub, {
		to, cc, bcc, subject,
		body: html || text || "",
		attachments: attachments?.map((a) => ({ filename: a.filename })),
		mailboxId,
		createdBy,
		originalRef: in_reply_to,
		channel: "api",
		phase: "preflight",
	});
	return c.json(risk);
});

sendEmailRoutes.post("/emails", async (c) => {
	const mailboxId = c.req.param("mailboxId")!;
	const parsed = parseSendEmailRequest(await c.req.json().catch(() => null));
	if (!parsed.ok) return c.json({ error: parsed.error }, 400);
	const { to, cc, bcc, from, subject, html, text, attachments, in_reply_to, references, thread_id, draft_id } = parsed.data;

	let toStr: string, fromEmail: string, fromDomain: string;
	try {
		({ toStr, fromEmail, fromDomain } = validateSender(to, from, mailboxId));
	} catch (e) {
		if (e instanceof SenderValidationError) return c.json({ error: e.message }, 400);
		throw e;
	}

	const createdBy = await resolveCreatedByFromDraft(c.var.mailboxStub, draft_id);
	const gate = await enforceSendRiskConfirmation(
		c.env,
		c.req.header("x-confirmation-token"),
		{
			mailboxId,
			to,
			cc,
			bcc,
			subject,
			body: html || text || "",
			attachments: attachments?.map((a) => ({ filename: a.filename })),
			createdBy,
			originalRef: in_reply_to,
			channel: "api",
		},
		(jti) => (c.var.mailboxStub as any).consumeJti(jti),
		c.var.mailboxStub,
	);
	if (!gate.ok) return c.json(gate.body, gate.status);

	const { messageId, outgoingMessageId } = generateMessageId(fromDomain);
	const stub = c.var.mailboxStub;
	const rateLimitError = await (stub as any).checkSendRateLimit();
	if (rateLimitError) return c.json({ error: rateLimitError }, 429);
	const attachmentData = await storeAttachments(c.env.BUCKET, messageId, attachments);

	await stub.createEmail(Folders.SENT, {
		id: messageId, subject, sender: fromEmail, recipient: toStr,
		cc: cc ? (Array.isArray(cc) ? cc.join(", ") : cc).toLowerCase() : null,
		bcc: bcc ? (Array.isArray(bcc) ? bcc.join(", ") : bcc).toLowerCase() : null,
		date: new Date().toISOString(), body: html || text || "",
		in_reply_to: in_reply_to || null, email_references: references ? JSON.stringify(references) : null,
		thread_id: thread_id || in_reply_to || messageId, message_id: outgoingMessageId,
		raw_headers: JSON.stringify([
			{ key: "from", value: typeof from === "string" ? from : `${from.name} <${from.email}>` },
			{ key: "to", value: Array.isArray(to) ? to.join(", ") : to },
			...(cc ? [{ key: "cc", value: Array.isArray(cc) ? cc.join(", ") : cc }] : []),
			...(bcc ? [{ key: "bcc", value: Array.isArray(bcc) ? bcc.join(", ") : bcc }] : []),
			{ key: "subject", value: subject }, { key: "date", value: new Date().toISOString() },
			{ key: "message-id", value: `<${outgoingMessageId}>` },
		]),
		send_risk: sendRiskRecord(gate),
		created_by: await resolveAuthor(stub, draft_id, html || text || ""),
	}, attachmentData);

	c.executionCtx.waitUntil(
		sendEmail(c.env.EMAIL, {
			to, cc, bcc, from, subject, html, text,
			attachments: attachments?.map((att) => ({ content: att.content, filename: att.filename, type: att.type, disposition: att.disposition || "attachment", contentId: att.contentId })),
			...(in_reply_to ? { headers: buildThreadingHeaders(in_reply_to, references || []) } : {}),
		})
			.then((sent) => saveAssignedMessageId(stub, messageId, sent))
			.catch((e) => console.error("Deferred email delivery failed:", (e as Error).message)),
	);
	return c.json({ id: messageId, status: "sent" }, 202);
});
