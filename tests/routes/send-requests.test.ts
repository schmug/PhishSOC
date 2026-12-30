// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

/**
 * Send requests end to end (#790): the real MCP tools create a request, the
 * real routes decide it, the real send-risk gate checks real tokens, and the
 * real SQL runs on node:sqlite. Only delivery, the classifier and R2 are fakes.
 */

import { DatabaseSync } from "node:sqlite";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { Hono } from "hono";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("agents/mcp", () => ({
	McpAgent: class {
		env: unknown;
		ctx = { waitUntil: () => {} };
		constructor(env: unknown) {
			this.env = env;
		}
	},
}));
vi.mock("cloudflare:workers", () => ({
	DurableObject: class {},
}));
vi.mock("../../workers/email-sender", () => ({ sendEmail: vi.fn(async () => ({ messageId: "x" })) }));
vi.mock("../../workers/lib/ai", async (orig) => ({
	...(await orig<typeof import("../../workers/lib/ai")>()),
	verifyDraft: vi.fn(async (_ai: unknown, body: string) => body),
}));

import { verifyDraft } from "../../workers/lib/ai";
import { sendEmail } from "../../workers/email-sender";
import { mailboxMigrations } from "../../workers/durableObject/migrations";
import type { PushDevice } from "../../workers/durableObject/push-subscriptions";
import * as impl from "../../workers/durableObject/send-requests";
import type { SqlLike } from "../../workers/durableObject/catchall-intel";
import type { AccessIdentity } from "../../workers/lib/access-identity";
import { computePayloadHash, signConfirmationToken } from "../../workers/lib/confirm-token";
import { EmailMCP } from "../../workers/mcp/index";
import { sendRequestRoutes } from "../../workers/routes/send-requests";
import { __setOutboundClassifier } from "../../workers/security/send-risk-llm";

const MB = "press@example.com";
const SECRET = "test-secret-at-least-32-chars-long-for-hs256!!";
const PERSON: AccessIdentity = { sub: "u1", email: "owner@example.com" };
const HOOK = "https://chat.example.net/hook";
const send = vi.mocked(sendEmail);

function makeWorld(access = "full", vars: Record<string, string> = {}) {
	const db = new DatabaseSync(":memory:");
	db.exec(mailboxMigrations.find((m) => m.name === "38_send_requests")!.sql);
	const sql: SqlLike = {
		exec: <T,>(q: string, ...p: unknown[]) => db.prepare(q).all(...(p as never[])) as T[],
	};
	const swept = () => (impl._sweepSendRequestsImpl(sql, Date.now()), sql);
	const devices: PushDevice[] = [];
	const jtis = new Set<string>();
	const rows: Array<{ folder: string; email: Record<string, unknown>; attachments: unknown[] }> = [];
	const stub = {
		sendRequestLimit: async () => impl._sendRequestLimitImpl(swept(), Date.now()),
		createSendRequest: async (m: impl.SendRequestMessage) => impl._createSendRequestImpl(swept(), m, Date.now()),
		findPendingSendRequest: async (key: string) => impl._findPendingSendRequestImpl(swept(), key),
		getSendRequest: async (id: string) => impl._getSendRequestImpl(swept(), id),
		listSendRequests: async () => impl._listSendRequestsImpl(swept()),
		decideSendRequest: async (id: string, d: Parameters<typeof impl._decideSendRequestImpl>[2]) =>
			impl._decideSendRequestImpl(swept(), id, d, Date.now()),
		finishSendRequest: async (id: string, r: Parameters<typeof impl._finishSendRequestImpl>[2]) =>
			impl._finishSendRequestImpl(sql, id, r),
		refreshPushDevices: async () => {},
		listPushDevices: async () => devices,
		deletePushDevice: async (endpoint: string) => void devices.splice(devices.findIndex((d) => d.endpoint === endpoint), 1),
		checkSendRateLimit: async () => null,
		consumeJti: async (j: string) => !jtis.has(j) && !!jtis.add(j),
		getSendContext: async () => ({ recipients: [], domainSendCounts: {}, knownDomains: [], originalVerdict: null, original: null }),
		claimConversation: async () => ({ status: "claimed" }),
		getEmail: async (id: string) =>
			id === "orig"
				? { id, message_id: "orig@else.org", thread_id: "t1", sender: "a@else.org", date: "2026-01-01", body: "Hello there" }
				: null,
		createEmail: async (folder: string, email: Record<string, unknown>, attachments: unknown[]) => {
			rows.push({ folder, email, attachments });
		},
		// Same order as MailboxDO: save the email, then close the request.
		recordSentRequest: async (id: string, email: Record<string, unknown>, attachments: unknown[]) => {
			if (impl._getSendRequestImpl(sql, id)?.status === "sent") return;
			await stub.createEmail("sent", email, attachments);
			impl._finishSendRequestImpl(sql, id, { status: "sent" });
		},
		moveSendRequestToDrafts: async (id: string, by: string, draft: Record<string, unknown>) => {
			if (impl._getSendRequestImpl(swept(), id)?.status !== "pending") return false;
			await stub.createEmail("draft", draft, []);
			return impl._decideSendRequestImpl(sql, id, { status: "edited", by }, Date.now());
		},
	};
	const r2 = new Map<string, Uint8Array>();
	const settings = { mcpAccess: access };
	const kv = new Map<string, string>();
	const env = {
		...vars,
		CONFIRMATION_TOKEN_SECRET: SECRET,
		RP_ORIGIN: "https://mail.example.com",
		NEW_EMAIL_WEBHOOK_URL: HOOK,
		BLOOM_KV: { get: async (k: string) => kv.get(k) ?? null },
		BUCKET: {
			head: async (k: string) => (k === `mailboxes/${MB}.json` ? {} : null),
			get: async (k: string) =>
				k === `mailboxes/${MB}.json`
					? { json: async () => settings, text: async () => JSON.stringify(settings) }
					: r2.has(k)
						? { body: r2.get(k), arrayBuffer: async () => r2.get(k)!.slice().buffer }
						: null,
			put: async (k: string, v: Uint8Array) => void r2.set(k, v),
			delete: async (k: string | string[]) => [k].flat().forEach((x) => r2.delete(x)),
		},
		MAILBOX: { idFromName: (n: string) => n, get: () => stub },
	};

	const mcp = async (name: string, args: Record<string, unknown>) => {
		const server = new (EmailMCP as unknown as new (env: unknown) => EmailMCP)(env);
		await server.init();
		const [a, b] = InMemoryTransport.createLinkedPair();
		await server.server.connect(b);
		const client = new Client({ name: "t", version: "0" });
		await client.connect(a);
		const res = await client.callTool({ name, arguments: { mailboxId: MB, ...args } });
		const text = (res.content as Array<{ text: string }>)[0].text;
		return { isError: res.isError === true, ...(text.startsWith("{") ? JSON.parse(text) : { text }) };
	};

	const http = (path: string, init: RequestInit = {}, identity: AccessIdentity | null = PERSON) => {
		const app = new Hono<{ Variables: { accessIdentity?: AccessIdentity } }>();
		app.use("*", async (c, next) => {
			if (identity) c.set("accessIdentity", identity);
			await next();
		});
		app.route("/api/v1/mailboxes/:mailboxId", sendRequestRoutes as never);
		return app.request(`/api/v1/mailboxes/${MB}/send-requests${path}`, init, env);
	};
	const post = (path: string, opts: { token?: string; body?: unknown; identity?: AccessIdentity | null } = {}) =>
		http(
			path,
			{
				method: "POST",
				headers: opts.token ? { "x-confirmation-token": opts.token } : {},
				body: JSON.stringify(opts.body ?? {}),
			},
			opts.identity === undefined ? PERSON : opts.identity,
		);

	/** A token as `/webauthn/authenticate/verify` mints it for this message. */
	const mint = async (
		m: { to: string | string[]; subject: string; body: string; files?: string[]; cc?: string },
		tier: 0 | 1 | 2 = 1,
	) => {
		const jti = crypto.randomUUID();
		kv.set(`confirm-jti:${jti}`, "1");
		const payloadHash = await computePayloadHash(m.to, m.subject, m.body, m.files ?? [], m.cc);
		return signConfirmationToken({ tier, mailboxId: MB, payloadHash, jti }, SECRET);
	};
	return { db, env, mcp, http, post, mint, rows, r2, stub, devices };
}

async function makeVapid() {
	const pair = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign"])) as CryptoKeyPair;
	return { publicKey: "k", privateJwk: await crypto.subtle.exportKey("jwk", pair.privateKey) };
}

const MAIL = { to: "creator@else.org", subject: "Hello", bodyHtml: "<p>Hi, I made a game.</p>" };
const STORED = { to: MAIL.to, subject: MAIL.subject, body: MAIL.bodyHtml };
const hook = vi.fn(async (_url: string | URL | Request, _init?: RequestInit) => new Response("ok"));

beforeEach(() => {
	vi.clearAllMocks();
	vi.stubGlobal("fetch", hook);
	__setOutboundClassifier(async () => ({ label: "safe", confidence: 0.9 }) as never);
});
afterEach(() => {
	vi.unstubAllGlobals();
	vi.useRealTimers();
	__setOutboundClassifier(null);
});

describe("asking to send", () => {
	it("stores an external send, sends nothing, and tells the webhook who it is for but not what it says", async () => {
		const w = makeWorld();
		const res = await w.mcp("send_email", MAIL);
		expect(res).toMatchObject({ isError: false, status: "pending_approval" });
		expect(res.approvalUrl).toBe(`https://mail.example.com/mailbox/press%40example.com/send-requests/${res.requestId}`);
		expect(send).not.toHaveBeenCalled();
		expect(w.rows).toEqual([]);
		expect(await w.mcp("get_send_request", { requestId: res.requestId })).toMatchObject({ status: "pending" });

		expect(hook).toHaveBeenCalledOnce();
		const text = JSON.parse(String(hook.mock.calls[0][1]!.body)).text as string;
		expect(text).toContain("from press@example.com to creator@else.org");
		expect(text).toContain(res.approvalUrl);
		expect(text).not.toContain("Hello");
		expect(text).not.toContain("I made a game");
	});

	it("still sends internal mail straight away with full access", async () => {
		const w = makeWorld();
		expect(await w.mcp("send_email", { ...MAIL, to: "me@example.com" })).toMatchObject({ status: "sent" });
		expect(send).toHaveBeenCalledOnce();
	});

	it("asks for every send, internal too, below full access", async () => {
		const w = makeWorld("draft");
		const res = await w.mcp("send_email", { ...MAIL, to: "me@example.com" });
		expect(res).toMatchObject({ status: "pending_approval" });
		expect(send).not.toHaveBeenCalled();
		// Tier 0 would pass the gate without a token; a request never does.
		expect((await w.post(`/${res.requestId}/approve`)).status).toBe(401);
		expect(send).not.toHaveBeenCalled();
	});

	it("is refused on a mailbox the operator left out of MCP_DRAFT_MAILBOXES", async () => {
		const w = makeWorld("draft", { MCP_DRAFT_MAILBOXES: "other@example.com" });
		expect(await w.mcp("send_email", MAIL)).toMatchObject({ isError: true });
		expect(await w.stub.listSendRequests()).toEqual([]);
	});

	it("returns the same request when the client repeats itself", async () => {
		const w = makeWorld();
		const first = await w.mcp("send_email", MAIL);
		const again = await w.mcp("send_email", MAIL);
		expect(again.requestId).toBe(first.requestId);
		expect(hook).toHaveBeenCalledOnce();
	});

	it("keeps one request when a retry overlaps, with an attachment, or gets a different rewrite", async () => {
		const w = makeWorld();
		const files = { attachments: [{ filename: "a.txt", content: btoa("one"), type: "text/plain" }] };
		vi.mocked(verifyDraft).mockResolvedValueOnce("<p>Rewrite one</p>").mockResolvedValueOnce("<p>Rewrite two</p>");
		const [a, b] = await Promise.all([w.mcp("send_email", { ...MAIL, ...files }), w.mcp("send_email", { ...MAIL, ...files })]);
		expect(a.requestId).toBe(b.requestId);
		expect((await w.mcp("send_email", { ...MAIL, ...files })).requestId).toBe(a.requestId);
		expect(hook).toHaveBeenCalledOnce();
		expect(w.r2.size).toBe(1);
		const other = [{ ...files.attachments[0], content: btoa("two") }];
		expect((await w.mcp("send_email", { ...MAIL, attachments: other })).requestId).not.toBe(a.requestId);
	});

	it("refuses HTML the approval page could show differently, before and after the verifier", async () => {
		const w = makeWorld();
		expect(await w.mcp("send_email", { ...MAIL, bodyHtml: "<p>Hi</p><!-- x -->" })).toMatchObject({ isError: true });
		vi.mocked(verifyDraft).mockResolvedValueOnce("<p>Hi</p><style>p{}</style>");
		expect(await w.mcp("send_email", MAIL)).toMatchObject({ isError: true });
		expect(await w.stub.listSendRequests()).toEqual([]);
	});

	it("stores a body without tags the way the page shows it", async () => {
		const w = makeWorld();
		const { requestId } = await w.mcp("send_email", { ...MAIL, bodyHtml: "Hi\nthere & all" });
		expect((await w.stub.getSendRequest(requestId))?.body).toBe(
			'<div style="white-space:pre-wrap">Hi<br>there &amp; all</div>',
		);
	});

	it("keeps Bcc out of the webhook", async () => {
		const w = makeWorld();
		await w.mcp("send_email", { ...MAIL, bcc: "quiet@else.org" });
		expect(String(hook.mock.calls[0][1]!.body)).not.toContain("quiet");
	});

	it("pushes to the mailbox's devices, drops one that is gone, and skips one whose person lost access", async () => {
		const w = makeWorld();
		const keys = { p256dh: "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4", auth: "BTBZMqHH6r4Tts7J_aSIgg" };
		const device = (path: string, email = "owner@example.com") => ({ endpoint: `https://web.push.apple.com/${path}`, ...keys, email, groups: [] });
		w.devices.push(device("phone"), device("old"), device("left", "former@example.com"));
		const settingsGet = w.env.BUCKET.get;
		w.env.BUCKET.get = (async (k: string) =>
			k === `mailboxes-acl/${MB}.json`
				? { json: async () => ({ owner: "owner@example.com", members: ["owner@example.com"] }) }
				: k === "org/web-push-vapid.json"
					? { json: async () => vapid }
					: settingsGet(k)) as never;
		const vapid = await makeVapid();
		hook.mockImplementation(async (url) => new Response(null, { status: new URL(String(url)).pathname === "/old" ? 410 : 201 }));
		await w.mcp("send_email", MAIL);
		await vi.waitFor(() => expect(w.devices.map((d) => new URL(d.endpoint).pathname)).toEqual(["/phone", "/left"]));
		const pushed = hook.mock.calls.map(([url]) => new URL(String(url))).filter((u) => u.hostname === "web.push.apple.com");
		expect(pushed.map((u) => u.pathname).sort()).toEqual(["/old", "/phone"]);
		hook.mockImplementation(async () => new Response("ok"));
	});

	it("takes only plain text where the operator limits drafts to it", async () => {
		const w = makeWorld("draft", { MCP_DRAFT_MAILBOXES: MB });
		expect(await w.mcp("send_email", MAIL)).toMatchObject({ isError: true });
		expect(await w.mcp("send_email", { ...MAIL, bodyHtml: "Hi there" })).toMatchObject({ status: "pending_approval" });
	});

	it("refuses the 11th new request in a day, even after the others are decided", async () => {
		const w = makeWorld();
		for (let i = 0; i < impl.MAX_SEND_REQUESTS_PER_DAY; i++) {
			const r = await w.mcp("send_email", { ...MAIL, subject: `n${i}` });
			await w.post(`/${r.requestId}/deny`);
		}
		const over = await w.mcp("send_email", { ...MAIL, subject: "one more" });
		expect(over).toMatchObject({ isError: true });
		expect(over.error).toContain("Too many send requests today");
		expect(await w.stub.listSendRequests()).toHaveLength(impl.MAX_SEND_REQUESTS_PER_DAY);
	});

	it("refuses an attachment it can't decode and keeps nothing", async () => {
		const w = makeWorld();
		const res = await w.mcp("send_email", {
			...MAIL,
			attachments: [
				{ filename: "ok.txt", content: btoa("fine"), type: "text/plain" },
				{ filename: "bad.txt", content: "%%%", type: "text/plain" },
			],
		});
		expect(res.isError).toBe(true);
		expect(w.r2.size).toBe(0);
	});
});

describe("approving", () => {
	it("sends exactly the stored message once and records who approved it", async () => {
		const w = makeWorld();
		const { requestId } = await w.mcp("send_email", { ...MAIL, cc: "friend@else.org" });
		const token = () => w.mint({ ...STORED, cc: "friend@else.org" });
		const ok = await w.post(`/${requestId}/approve`, { token: await token() });
		expect(ok.status).toBe(200);
		expect(send).toHaveBeenCalledOnce();
		expect(send.mock.calls[0][1]).toEqual({
			to: MAIL.to,
			cc: "friend@else.org",
			from: MB,
			subject: MAIL.subject,
			html: MAIL.bodyHtml,
		});
		const { folder, email } = w.rows[0];
		expect(folder).toBe("sent");
		expect(email).toMatchObject({ id: requestId, created_by: "agent", drafted_by: expect.any(String), body: MAIL.bodyHtml });
		expect(JSON.parse(email.send_risk as string)).toMatchObject({
			confirmed: true,
			approval: { approved_by: PERSON.email, requested_by: null },
		});

		// A second approval, even with a fresh valid token, sends nothing.
		expect((await w.post(`/${requestId}/approve`, { token: await token() })).status).toBe(409);
		expect(send).toHaveBeenCalledOnce();
		expect(await w.mcp("get_send_request", { requestId })).toMatchObject({ status: "sent", emailId: requestId });
	});

	it("sends once when two approvals race", async () => {
		const w = makeWorld();
		const { requestId } = await w.mcp("send_email", MAIL);
		const tokens = await Promise.all([w.mint(STORED), w.mint(STORED)]);
		const codes = (await Promise.all(tokens.map((token) => w.post(`/${requestId}/approve`, { token })))).map((r) => r.status);
		expect(codes.sort()).toEqual([200, 409]);
		expect(send).toHaveBeenCalledOnce();
	});

	it("refuses a missing token, a token for another message, and a replayed token", async () => {
		const w = makeWorld();
		const { requestId } = await w.mcp("send_email", MAIL);
		const approve = async (token?: string) => (await w.post(`/${requestId}/approve`, { token })).status;
		expect(await approve()).toBe(401);
		expect(await approve(await w.mint({ ...STORED, body: "<p>Something else</p>" }))).toBe(401);
		expect(await approve(await w.mint({ ...STORED, to: "other@else.org" }))).toBe(401);
		expect(send).not.toHaveBeenCalled();

		const token = await w.mint(STORED);
		expect(await approve(token)).toBe(200);
		const second = await w.mcp("send_email", MAIL);
		expect((await w.post(`/${second.requestId}/approve`, { token })).status).toBe(401);
		expect(send).toHaveBeenCalledOnce();
	});

	it.each([
		["a service token", { sub: "svc" }],
		["no identity", null],
	])("refuses %s on every decision", async (_name, identity) => {
		const w = makeWorld();
		const { requestId } = await w.mcp("send_email", MAIL);
		for (const action of ["approve", "deny", "edit"]) {
			const res = await w.post(`/${requestId}/${action}`, { token: await w.mint(STORED), identity });
			expect(res.status).toBe(403);
		}
		expect(send).not.toHaveBeenCalled();
		expect((await w.stub.getSendRequest(requestId))?.status).toBe("pending");
	});

	it("gives MCP clients no way to decide", async () => {
		const w = makeWorld();
		const { requestId } = await w.mcp("send_email", MAIL);
		// A token the client makes up is refused, and it leaves the request alone.
		expect(await w.mcp("send_email", { ...MAIL, confirmationToken: "a.b.c" })).toMatchObject({ isError: true });
		expect(send).not.toHaveBeenCalled();
		expect((await w.stub.getSendRequest(requestId))?.status).toBe("pending");
	});

	it("asks again when the send risk went up since the step-up", async () => {
		const w = makeWorld();
		const { requestId } = await w.mcp("send_email", MAIL);
		__setOutboundClassifier(async () => ({ label: "malicious_outbound", confidence: 0.9 }) as never);
		const res = await w.post(`/${requestId}/approve`, { token: await w.mint(STORED, 1) });
		expect(res.status).toBe(401);
		expect(await res.json()).toMatchObject({ error: "confirmation_required", risk: { tier: 2 } });
		expect(send).not.toHaveBeenCalled();
		expect((await w.post(`/${requestId}/approve`, { token: await w.mint(STORED, 2) })).status).toBe(200);
	});

	it("keeps the quoted original and the threading on a reply", async () => {
		const w = makeWorld();
		const { requestId } = await w.mcp("send_reply", { agent: "Support desk", ...MAIL, originalEmailId: "orig" });
		const { request } = (await (await w.http(`/${requestId}`)).json()) as { request: { body: string; to: string } };
		expect(request.body).toContain("Hello there");
		const token = await w.mint({ to: MAIL.to, subject: MAIL.subject, body: request.body });
		expect((await w.post(`/${requestId}/approve`, { token })).status).toBe(200);
		expect(send.mock.calls[0][1]).toMatchObject({
			html: request.body,
			headers: { "In-Reply-To": "<orig@else.org>", References: "<orig@else.org>" },
		});
		expect(w.rows[0].email).toMatchObject({ thread_id: "t1", in_reply_to: "orig@else.org" });
	});

	it("sends the stored attachment and keeps it on the sent email", async () => {
		const w = makeWorld();
		const { requestId } = await w.mcp("send_email", {
			...MAIL,
			attachments: [{ filename: "a.txt", content: btoa("file text"), type: "text/plain" }],
		});
		const { request } = (await (await w.http(`/${requestId}`)).json()) as { request: { attachments: Array<{ id: string }> } };
		const file = await w.http(`/${requestId}/attachments/${request.attachments[0].id}`);
		expect(await file.text()).toBe("file text");
		expect(file.headers.get("content-type")).toBe("application/octet-stream");
		// The composer can't carry it, so editing would lose it.
		expect((await w.post(`/${requestId}/edit`)).status).toBe(409);
		const token = await w.mint({ ...STORED, files: ["a.txt"] });
		expect((await w.post(`/${requestId}/approve`, { token })).status).toBe(200);
		expect(send.mock.calls[0][1].attachments).toMatchObject([{ filename: "a.txt", content: btoa("file text") }]);
		expect(w.rows[0].attachments).toMatchObject([{ email_id: requestId, filename: "a.txt" }]);
		expect(w.r2.size).toBe(1);
	});

	it("approves an attachment whose name has spaces around it", async () => {
		const w = makeWorld();
		const { requestId } = await w.mcp("send_email", {
			...MAIL,
			attachments: [{ filename: " a.txt ", content: btoa("x"), type: "text/plain" }],
		});
		expect((await w.stub.getSendRequest(requestId))?.attachments[0].filename).toBe("a.txt");
		const token = await w.mint({ ...STORED, files: ["a.txt"] });
		expect((await w.post(`/${requestId}/approve`, { token })).status).toBe(200);
	});

	it("tries again to save the sent email, and says so when it can't", async () => {
		const w = makeWorld();
		const save = vi.spyOn(w.stub, "createEmail");
		save.mockRejectedValueOnce(new Error("reset"));
		const first = await w.mcp("send_email", MAIL);
		expect((await w.post(`/${first.requestId}/approve`, { token: await w.mint(STORED) })).status).toBe(200);
		expect(w.rows).toHaveLength(1);

		save.mockRejectedValue(new Error("reset"));
		const second = await w.mcp("send_email", MAIL);
		expect((await w.post(`/${second.requestId}/approve`, { token: await w.mint(STORED) })).status).toBe(200);
		expect(await w.mcp("get_send_request", { requestId: second.requestId })).toMatchObject({
			status: "sent",
			failure: expect.stringContaining("could not be saved"),
		});
		expect(send).toHaveBeenCalledTimes(2);
	});

	it("reports a delivery failure and does not try again", async () => {
		const w = makeWorld();
		const { requestId } = await w.mcp("send_email", MAIL);
		send.mockRejectedValueOnce(new Error("mailbox unavailable"));
		expect((await w.post(`/${requestId}/approve`, { token: await w.mint(STORED) })).status).toBe(502);
		expect((await w.post(`/${requestId}/approve`, { token: await w.mint(STORED) })).status).toBe(409);
		expect(await w.mcp("get_send_request", { requestId })).toMatchObject({
			status: "failed",
			failure: "Failed to send: mailbox unavailable",
		});
		expect(w.rows).toEqual([]);
	});
});

describe("not sending", () => {
	it("denies with a reason the client can read, and forgets the message", async () => {
		const w = makeWorld();
		const { requestId } = await w.mcp("send_email", {
			...MAIL,
			attachments: [{ filename: "a.txt", content: btoa("x"), type: "text/plain" }],
		});
		expect((await w.post(`/${requestId}/deny`, { body: { reason: "Too long" } })).status).toBe(200);
		expect(await w.mcp("get_send_request", { requestId })).toMatchObject({ status: "denied", reason: "Too long" });
		expect((await w.stub.getSendRequest(requestId))?.body).toBe("");
		expect(w.r2.size).toBe(0);
		expect((await w.post(`/${requestId}/approve`, { token: await w.mint(STORED, 1) })).status).toBe(409);
		expect(send).not.toHaveBeenCalled();
	});

	it("expires after 72 hours", async () => {
		const w = makeWorld();
		const { requestId } = await w.mcp("send_email", MAIL);
		vi.useFakeTimers({ now: Date.now() + impl.SEND_REQUEST_TTL_MS + 1000, toFake: ["Date"] });
		expect(await w.mcp("get_send_request", { requestId })).toMatchObject({ status: "expired" });
		expect((await w.post(`/${requestId}/approve`, { token: await w.mint(STORED) })).status).toBe(409);
		expect(send).not.toHaveBeenCalled();
	});

	it("turns into a draft and closes the request", async () => {
		const w = makeWorld();
		const { requestId } = await w.mcp("send_reply", { agent: "Support desk", ...MAIL, originalEmailId: "orig" });
		const res = await w.post(`/${requestId}/edit`);
		const { draftId } = (await res.json()) as { draftId: string };
		expect(w.rows).toHaveLength(1);
		expect(w.rows[0]).toMatchObject({
			folder: "draft",
			email: { id: draftId, in_reply_to: "orig", thread_id: "t1", recipient: MAIL.to, created_by: "agent", drafted_by: "Support desk" },
		});
		expect(await w.mcp("get_send_request", { requestId })).toMatchObject({ status: "edited" });
		expect(send).not.toHaveBeenCalled();
	});
});

describe("a failed edit", () => {
	it("keeps the request and its text", async () => {
		const w = makeWorld();
		const { requestId } = await w.mcp("send_email", MAIL);
		vi.spyOn(w.stub, "createEmail").mockRejectedValueOnce(new Error("reset"));
		expect((await w.post(`/${requestId}/edit`)).status).toBe(500);
		expect(await w.stub.getSendRequest(requestId)).toMatchObject({ status: "pending", body: MAIL.bodyHtml });
	});
});

describe("the send_requests table", () => {
	it("caps pending requests, and fails a send that was interrupted", () => {
		const { db } = makeWorld();
		const sql: SqlLike = { exec: <T,>(q: string, ...p: unknown[]) => db.prepare(q).all(...(p as never[])) as T[] };
		const DAY = 24 * 60 * 60 * 1000;
		const message = (id: string): impl.SendRequestMessage => ({
			id, to: "a@b.org", cc: null, bcc: null, subject: "s", body: "b", attachments: [], originalRef: null,
			inReplyTo: null, references: [], threadId: id, dedupeKey: id, requestedBy: null,
		});
		// Ten on day 0 and ten on day 1 fill the pending limit without passing the daily one.
		for (let i = 0; i < impl.MAX_PENDING_SEND_REQUESTS; i++) {
			expect(impl._createSendRequestImpl(sql, message(`r${i}`), i < 10 ? 0 : DAY).ok).toBe(true);
		}
		const over = impl._createSendRequestImpl(sql, message("over"), 2 * DAY);
		expect(over).toMatchObject({ ok: false, error: expect.stringContaining("waiting for approval") });

		impl._decideSendRequestImpl(sql, "r0", { status: "sending", by: "p" }, 2 * DAY);
		impl._sweepSendRequestsImpl(sql, 2 * DAY + impl.SEND_REQUEST_SENDING_TIMEOUT_MS + 1);
		expect(impl._getSendRequestImpl(sql, "r0")).toMatchObject({ status: "failed" });
	});
});
