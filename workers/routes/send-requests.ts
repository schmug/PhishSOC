// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

/**
 * Where a person decides on mail an MCP client asked to send (#790).
 * Mounted under `/api/v1/mailboxes/:mailboxId` in workers/index.ts.
 *
 * Every decision needs an interactive Access identity on top of the mailbox
 * ACL, so a service token can read requests but not decide them. Approving
 * also needs a step-up token bound to the stored message.
 */

import { Hono } from "hono";
import { createMiddleware } from "hono/factory";
import { z } from "zod";
import type { SendRequest } from "../durableObject/send-requests";
import { getAccessIdentity, isInteractive, type AccessVariables } from "../lib/access-identity";
import { attachmentObjectKey } from "../lib/attachments";
import { stripHtmlToText } from "../lib/email-helpers";
import { callerGroupsFromJwt } from "../lib/mailbox-acl";
import { requireMailbox, type MailboxContext } from "../lib/mailbox";
import { checkSendRequestBody } from "../lib/send-request-body";
import { approveSendRequest, assessSendRequest, deleteRequestAttachments } from "../lib/send-requests";

type Context = {
	Bindings: MailboxContext["Bindings"];
	Variables: MailboxContext["Variables"] & AccessVariables & { person: string };
};

const NOT_FOUND = { error: "Send request not found" };
const NOT_PENDING = { error: "This request has already been decided or has expired." };
const DenyBody = z.object({ reason: z.string().trim().max(500).optional() });

export const sendRequestRoutes = new Hono<Context>();

sendRequestRoutes.use("/send-requests", requireMailbox);
sendRequestRoutes.use("/send-requests/*", requireMailbox);

/** Decisions belong to a signed-in person: never a service token. */
const requirePerson = createMiddleware<Context>(async (c, next) => {
	const identity = getAccessIdentity(c);
	if (!identity?.email || !isInteractive(identity)) {
		return c.json({ error: "Only a signed-in person can decide on a send request." }, 403);
	}
	c.set("person", identity.email);
	await next();
});

function summary({ body: _body, dedupeKey: _key, references: _refs, inReplyTo: _reply, ...rest }: SendRequest) {
	return rest;
}

sendRequestRoutes.get("/send-requests", async (c) => {
	const requests = await c.var.mailboxStub.listSendRequests();
	return c.json({ requests: requests.map(summary) });
});

sendRequestRoutes.get("/send-requests/:requestId", async (c) => {
	const email = getAccessIdentity(c)?.email;
	if (email) {
		await c.var.mailboxStub.refreshPushDevices(email, callerGroupsFromJwt(c.req.header("cf-access-jwt-assertion")), null);
	}
	const mailboxId = c.req.param("mailboxId" as never) as string;
	const request = await c.var.mailboxStub.getSendRequest(c.req.param("requestId"));
	if (!request) return c.json(NOT_FOUND, 404);
	if (request.status !== "pending") return c.json({ request: summary(request) });
	const checked = checkSendRequestBody(request.body);
	return c.json({
		request: {
			...summary(request),
			body: request.body,
			// Shows text and links that styling in the HTML could hide.
			text: stripHtmlToText(request.body),
			links: checked.ok ? checked.links : [],
			risk: await assessSendRequest(c.env, c.var.mailboxStub, mailboxId, request),
		},
	});
});

sendRequestRoutes.get("/send-requests/:requestId/attachments/:attachmentId", async (c) => {
	const request = await c.var.mailboxStub.getSendRequest(c.req.param("requestId"));
	const attachment = request?.attachments.find((a) => a.id === c.req.param("attachmentId"));
	if (!request || !attachment) return c.json({ error: "Attachment not found" }, 404);
	const obj = await c.env.BUCKET.get(attachmentObjectKey(request.id, attachment.id, attachment.filename));
	if (!obj) return c.json({ error: "Attachment file not found" }, 404);
	// The type is whatever the client claimed, so never let the browser act on it.
	return new Response(obj.body, {
		headers: {
			"Content-Type": "application/octet-stream",
			"X-Content-Type-Options": "nosniff",
			"Content-Disposition": `attachment; filename*=UTF-8''${encodeURIComponent(attachment.filename)}`,
		},
	});
});

sendRequestRoutes.post("/send-requests/:requestId/approve", requirePerson, async (c) => {
	const mailboxId = c.req.param("mailboxId" as never) as string;
	const request = await c.var.mailboxStub.getSendRequest(c.req.param("requestId"));
	if (!request) return c.json(NOT_FOUND, 404);
	const result = await approveSendRequest(
		c.env,
		c.var.mailboxStub,
		mailboxId,
		request,
		c.var.person,
		c.req.header("x-confirmation-token"),
	);
	return c.json(result.body, result.status);
});

sendRequestRoutes.post("/send-requests/:requestId/deny", requirePerson, async (c) => {
	const parsed = DenyBody.safeParse(await c.req.json().catch(() => ({})));
	if (!parsed.success) return c.json({ error: "The reason can be at most 500 characters." }, 400);
	const request = await c.var.mailboxStub.getSendRequest(c.req.param("requestId"));
	if (!request) return c.json(NOT_FOUND, 404);
	const denied = await c.var.mailboxStub.decideSendRequest(request.id, {
		status: "denied",
		by: c.var.person,
		reason: parsed.data.reason || null,
	});
	if (!denied) return c.json(NOT_PENDING, 409);
	await deleteRequestAttachments(c.env, request);
	return c.json({ status: "denied" });
});

/** Close the request and keep its message as a draft the person can change. */
sendRequestRoutes.post("/send-requests/:requestId/edit", requirePerson, async (c) => {
	const mailboxId = c.req.param("mailboxId" as never) as string;
	const stub = c.var.mailboxStub;
	const request = await stub.getSendRequest(c.req.param("requestId"));
	if (!request) return c.json(NOT_FOUND, 404);
	if (request.attachments.length > 0) {
		return c.json({ error: "The composer can't send attachments, so this request can't be edited." }, 409);
	}
	const field = (v: string | string[] | null) => (Array.isArray(v) ? v.join(", ") : v);
	const draftId = crypto.randomUUID();
	const moved = await stub.moveSendRequestToDrafts(
		request.id,
		c.var.person,
		{
			id: draftId,
			subject: request.subject,
			sender: mailboxId.toLowerCase(),
			recipient: field(request.to) ?? "",
			cc: field(request.cc),
			bcc: field(request.bcc),
			date: new Date().toISOString(),
			body: request.body,
			// Drafts name the email they reply to by row id.
			in_reply_to: request.originalRef,
			email_references: null,
			thread_id: request.originalRef ? request.threadId : draftId,
			// An edit doesn't change who wrote it, same as update_draft.
			created_by: "agent",
			drafted_by: request.draftedBy ?? request.agent ?? null,
		},
	);
	if (!moved) return c.json(NOT_PENDING, 409);
	return c.json({ status: "edited", draftId });
});
