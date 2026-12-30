// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

/**
 * GET /api/v1/today: everything that needs a person, over all their mailboxes,
 * and what agents did in the last day. Like /api/v1/inbox it runs outside
 * requireMailbox, so it applies each mailbox's ACL itself.
 *
 * The per-mailbox routes below it are mounted under
 * /api/v1/mailboxes/:mailboxId and use requireMailbox.
 */

import { Hono } from "hono";
import type { TodayResponse } from "../../shared/follow-up";
import { FollowUpInput } from "../../shared/follow-up";
import { DraftRequest } from "../../shared/draft";
import { Folders } from "../../shared/folders";
import { getAccessIdentity, isInteractive, type AccessVariables } from "../lib/access-identity";
import { getMailboxStub } from "../lib/email-helpers";
import { readInboxMailboxes } from "../lib/inbox-mailboxes";
import { requireMailbox, type MailboxContext } from "../lib/mailbox";
import { callerEmailFromJwt, callerGroupsFromJwt } from "../lib/mailbox-acl";
import { selectInboxMailboxes } from "../lib/unified-inbox";
import type { Env } from "../types";

const ACTIONS_WINDOW_MS = 24 * 60 * 60 * 1000;
const MAX_ACTIONS = 100;

function verdictAction(raw: string | null | undefined): string | null {
	try {
		return raw ? (JSON.parse(raw) as { action?: string }).action ?? null : null;
	} catch {
		return null;
	}
}

export const todayRoutes = new Hono<{ Bindings: Env }>();

todayRoutes.get("/", async (c) => {
	const jwt = c.req.header("cf-access-jwt-assertion");
	const { mailboxes, acls, flags } = await readInboxMailboxes(c.env);
	const hidden = new Set(mailboxes.filter((_, i) => flags[i]?.hidden).map((m) => m.id));
	const { selected, unreadable } = selectInboxMailboxes(
		mailboxes,
		acls,
		// Hiding a mailbox hides its everyday mail, not what someone put on the list.
		flags.map((f) => f && { ...f, hidden: false }),
		callerEmailFromJwt(jwt)?.toLowerCase() ?? null,
		callerGroupsFromJwt(jwt),
		import.meta.env.DEV,
	);
	const out: TodayResponse = {
		needs_you: [],
		later: [],
		approvals: [],
		unread: 0,
		actions: [],
		failed: unreadable.map((m) => m.id),
	};
	const since = Date.now() - ACTIONS_WINDOW_MS;
	const pages = await Promise.allSettled(
		selected.map((m) => getMailboxStub(c.env, m.id).getToday(!hidden.has(m.id), since)),
	);
	pages.forEach((page, i) => {
		const mailbox = selected[i].id;
		if (page.status === "rejected") {
			console.error("today: mailbox query failed:", (page.reason as Error)?.message);
			out.failed.push(mailbox);
			return;
		}
		const tag = <T extends object>(rows: T[]) => rows.map((r) => ({ ...r, mailbox }));
		out.needs_you.push(...tag(page.value.now));
		out.later.push(...tag(page.value.later));
		out.approvals.push(...tag(page.value.approvals));
		out.actions.push(...tag(page.value.actions));
		if (!hidden.has(mailbox)) out.unread += page.value.unread;
	});
	out.needs_you.sort((a, b) => (b.date ?? "").localeCompare(a.date ?? ""));
	out.later.sort((a, b) => (a.due_at ?? "9999").localeCompare(b.due_at ?? "9999"));
	out.approvals.sort((a, b) => a.created_at - b.created_at);
	out.actions = out.actions.sort((a, b) => b.at.localeCompare(a.at)).slice(0, MAX_ACTIONS);
	return c.json(out);
});

type Context = {
	Bindings: MailboxContext["Bindings"];
	Variables: MailboxContext["Variables"] & AccessVariables;
};

export const followUpRoutes = new Hono<Context>();

followUpRoutes.use("/follow-ups/*", requireMailbox);
followUpRoutes.use("/agent-actions/*", requireMailbox);

followUpRoutes.get("/follow-ups/:threadId", async (c) => {
	const threadId = c.req.param("threadId");
	const stub = c.var.mailboxStub;
	const [followUp, claim] = await Promise.all([stub.getFollowUp(threadId), stub.getClaim(threadId)]);
	return c.json({ followUp, claim });
});

// Lets any agent answer again. For a signed-in person, never a service token.
followUpRoutes.delete("/follow-ups/:threadId/claim", async (c) => {
	if (!isInteractive(getAccessIdentity(c)) && !import.meta.env.DEV) {
		return c.json({ error: "Only a signed-in person can free a conversation." }, 403);
	}
	await c.var.mailboxStub.clearClaim(c.req.param("threadId"));
	return c.json({ ok: true });
});

followUpRoutes.put("/follow-ups/:threadId", async (c) => {
	const parsed = FollowUpInput.safeParse(await c.req.json().catch(() => null));
	if (!parsed.success) return c.json({ error: parsed.error.issues[0]?.message ?? "Invalid follow-up" }, 400);
	const mailboxId = c.req.param("mailboxId" as never) as string;
	const name = getAccessIdentity(c)?.email ?? "You";
	const ok = await c.var.mailboxStub.setFollowUp(mailboxId, c.req.param("threadId"), parsed.data, { name, agent: false });
	return ok ? c.json({ ok: true }) : c.json({ error: "Conversation not found" }, 404);
});

/** Ask the assistant for a draft now, or for a change to the one there is. Replaces its earlier drafts. */
followUpRoutes.post("/follow-ups/:threadId/draft", async (c) => {
	const parsed = DraftRequest.safeParse(await c.req.json().catch(() => null));
	if (!parsed.success) return c.json({ error: "Invalid request" }, 400);
	const mailboxId = decodeURIComponent(c.req.param("mailboxId" as never) as string);
	const threadId = c.req.param("threadId");
	const stub = c.var.mailboxStub;
	const { emailId, instruction, draft } = parsed.data;
	const email = await stub.getEmail(emailId);
	if (!email || (email.thread_id ?? email.id) !== threadId || email.folder_id === Folders.DRAFT || email.folder_id === Folders.SENT) {
		return c.json({ error: "Email not found" }, 404);
	}
	if (verdictAction(email.security_verdict) !== "allow") {
		return c.json({ error: "The security scan didn't clear this mail, so the assistant won't answer it." }, 409);
	}
	// The stub's own type is too deep for the compiler here.
	const reader = stub as unknown as {
		getThreadEmails(id: string): Promise<Array<{ id: string; folder_id: string; created_by: string | null }>>;
	};
	const drafts = async () =>
		(await reader.getThreadEmails(threadId))
			.filter((e) => e.folder_id === Folders.DRAFT && e.created_by === "agent")
			.map((e) => e.id);
	const before = await drafts();
	// Only a signed-in person gets a draft while an agent is answering.
	const requested = isInteractive(getAccessIdentity(c)) || import.meta.env.DEV;
	const agent = c.env.EMAIL_AGENT.get(c.env.EMAIL_AGENT.idFromName(mailboxId)) as unknown as { fetch(r: Request): Promise<Response> };
	const res = await agent.fetch(
		new Request("https://agents/onNewEmail", {
			method: "POST",
			headers: { "Content-Type": "application/json" },
			body: JSON.stringify({ mailboxId, emailId, sender: email.sender, subject: email.subject ?? "", threadId, requested, instruction, draft }),
		}),
	);
	if (!res.ok) console.error("draft request failed:", res.status);
	const written = (await drafts()).filter((id) => !before.includes(id));
	if (written.length === 0) return c.json({ error: "The assistant didn't write a draft. Its chat in this mailbox says why." }, 502);
	for (const id of before) await stub.deleteEmail(id);
	return c.json({ ok: true });
});

followUpRoutes.post("/agent-actions/:id/undo", async (c) => {
	const id = Number(c.req.param("id"));
	if (!Number.isInteger(id)) return c.json({ error: "Not found" }, 404);
	if (await c.var.mailboxStub.undoAgentAction(id)) return c.json({ ok: true });
	return c.json({ error: "This can't be undone any more, because something changed since." }, 409);
});
