// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

import { Hono } from "hono";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { TodayResponse } from "../../shared/follow-up";
import { followUpRoutes, todayRoutes } from "../../workers/routes/today";

const jwt = (email: string) => `${btoa('{"alg":"none"}')}.${btoa(JSON.stringify({ email })).replace(/=/g, "")}.`;

function setup(identity?: object) {
	const store: Record<string, unknown> = {
		"mailboxes/a@x.test.json": {},
		"mailboxes/hidden@x.test.json": { hideFromAllInboxes: true },
		"mailboxes/trap@x.test.json": { honeypot: { enabled: true } },
		"mailboxes/bob@x.test.json": {},
		"mailboxes-acl/bob@x.test.json": { owner: "bob@x.test", members: ["bob@x.test"] },
	};
	const stubs: Record<string, any> = {};
	const stub = (id: string) =>
		(stubs[id] ??= {
			getToday: vi.fn(async (auto: boolean) => ({
				now: [{ thread_id: `t-${id}`, date: auto ? "2026-12-01" : "2026-12-02" }],
				later: [],
				approvals: [{ id: "r", subject: "Hi", to: ["c@y.test"], created_at: 1 }],
				actions: [{ id: 1, at: "2026-12-01" }],
				unread: 3,
			})),
			setFollowUp: vi.fn(async () => true),
			clearClaim: vi.fn(async () => {}),
			undoAgentAction: vi.fn(async (n: number) => n === 1),
		});
	const app = new Hono<{ Variables: { accessIdentity?: object } }>();
	app.use("*", async (c, next) => {
		if (identity) c.set("accessIdentity", identity);
		await next();
	});
	app.route("/api/v1/today", todayRoutes as unknown as Hono);
	app.route("/api/v1/mailboxes/:mailboxId", followUpRoutes as unknown as Hono);
	const env = {
		BUCKET: {
			get: async (k: string) => (store[k] ? { json: async () => store[k] } : null),
			head: async (k: string) => (store[k] ? {} : null),
			list: async ({ prefix }: { prefix: string }) => ({
				objects: Object.keys(store).filter((k) => k.startsWith(prefix)).map((key) => ({ key })),
			}),
		},
		MAILBOX: { idFromName: (n: string) => n, get: stub },
	};
	const call = (path: string, init: RequestInit = {}) =>
		app.request(`/api/v1${path}`, { ...init, headers: { "cf-access-jwt-assertion": jwt("alice@x.test") } }, env);
	return { call, stubs, stub, env };
}

describe("GET /today", () => {
	afterEach(() => vi.restoreAllMocks());

	it("covers what the caller may see, and hidden mailboxes only for what was put on the list", async () => {
		const { call, stubs } = setup();
		const body = (await (await call("/today")).json()) as TodayResponse;
		expect(body.needs_you.map((i) => i.mailbox)).toEqual(["hidden@x.test", "a@x.test"]);
		expect(body.approvals).toHaveLength(2);
		expect(body.unread).toBe(3);
		expect(Object.keys(stubs).sort()).toEqual(["a@x.test", "hidden@x.test"]);
		expect(stubs["hidden@x.test"].getToday.mock.calls[0][0]).toBe(false);
	});

	it("names a mailbox that failed", async () => {
		vi.spyOn(console, "error").mockImplementation(() => {});
		const { call, stub } = setup();
		stub("a@x.test").getToday.mockRejectedValue(new Error("down"));
		const body = (await (await call("/today")).json()) as TodayResponse;
		expect(body.failed).toEqual(["a@x.test"]);
		expect(body.needs_you).toHaveLength(1);
	});
});

describe("changing follow-ups", () => {
	const put = (body: unknown): RequestInit => ({ method: "PUT", body: JSON.stringify(body) });

	it("saves for the mailbox, checks the input and keeps other people out", async () => {
		const { call, stubs } = setup();
		expect((await call("/mailboxes/a@x.test/follow-ups/t1", put({ state: "todo", note: " Call " }))).status).toBe(200);
		expect(stubs["a@x.test"].setFollowUp).toHaveBeenCalledWith(
			"a@x.test", "t1", { state: "todo", note: "Call" }, expect.objectContaining({ agent: false }),
		);
		for (const bad of [{ state: "later" }, { state: "todo", dueAt: "soon" }, { state: "todo", note: "x".repeat(501) }, null]) {
			expect((await call("/mailboxes/a@x.test/follow-ups/t1", put(bad))).status).toBe(400);
		}
		expect((await call("/mailboxes/bob@x.test/follow-ups/t1", put({ state: "done" }))).status).toBe(403);
		expect((await call("/mailboxes/bob@x.test/agent-actions/1/undo", { method: "POST" })).status).toBe(403);
	});

	it("frees a conversation for a signed-in person only", async () => {
		vi.stubEnv("DEV", false);
		const path = "/mailboxes/a@x.test/follow-ups/t1/claim";
		const person = setup({ sub: "1", email: "alice@x.test" });
		expect((await person.call(path, { method: "DELETE" })).status).toBe(200);
		expect(person.stubs["a@x.test"].clearClaim).toHaveBeenCalledWith("t1");
		const token = setup({ sub: "2" });
		expect((await token.call(path, { method: "DELETE" })).status).toBe(403);
		expect(token.stubs["a@x.test"]?.clearClaim).not.toHaveBeenCalled();
		vi.unstubAllEnvs();
	});

	it("says when an action can't be undone any more", async () => {
		const { call } = setup();
		expect((await call("/mailboxes/a@x.test/agent-actions/1/undo", { method: "POST" })).status).toBe(200);
		expect((await call("/mailboxes/a@x.test/agent-actions/2/undo", { method: "POST" })).status).toBe(409);
	});
});

describe("asking for a draft", () => {
	const ask = (body: unknown): RequestInit => ({ method: "POST", body: JSON.stringify(body) });
	const mail = { id: "e1", thread_id: "t1", folder_id: "inbox", sender: "x@y.test", subject: "Hi", security_verdict: '{"action":"allow"}' };

	function withMail(email: object, writes = true) {
		const { call, stub, env } = setup();
		const drafts = [
			{ id: "old", folder_id: "draft", created_by: "agent" },
			{ id: "mine", folder_id: "draft", created_by: "user" },
		];
		const box = stub("a@x.test");
		box.getEmail = vi.fn(async () => email);
		box.getThreadEmails = vi.fn(async () => [...drafts]);
		box.deleteEmail = vi.fn();
		const agent = vi.fn(async (_r: Request) => {
			if (writes) drafts.push({ id: "new", folder_id: "draft", created_by: "agent" });
			return new Response("{}");
		});
		Object.assign(env, { EMAIL_AGENT: { idFromName: (n: string) => n, get: () => ({ fetch: agent }) } });
		return { call, box, agent };
	}

	it("replaces the assistant's earlier draft and leaves the person's own", async () => {
		const { call, box, agent } = withMail(mail);
		const res = await call("/mailboxes/a@x.test/follow-ups/t1/draft", ask({ emailId: "e1", instruction: "Shorter", draft: "Long" }));
		expect(res.status).toBe(200);
		expect(await agent.mock.calls[0][0].json()).toMatchObject({ mailboxId: "a@x.test", requested: true, sender: "x@y.test", instruction: "Shorter", draft: "Long" });
		expect(box.deleteEmail.mock.calls).toEqual([["old"]]);
	});

	it("keeps the earlier draft when no new one was written", async () => {
		const { call, box } = withMail(mail, false);
		expect((await call("/mailboxes/a@x.test/follow-ups/t1/draft", ask({ emailId: "e1" }))).status).toBe(502);
		expect(box.deleteEmail).not.toHaveBeenCalled();
	});

	it("refuses flagged mail, unscanned mail, other conversations and other people's mailboxes", async () => {
		for (const [email, status] of [
			[{ ...mail, security_verdict: '{"action":"tag"}' }, 409],
			[{ ...mail, security_verdict: null }, 409],
			[{ ...mail, thread_id: "t2" }, 404],
			[{ ...mail, folder_id: "sent" }, 404],
		] as const) {
			const { call, agent } = withMail(email);
			expect((await call("/mailboxes/a@x.test/follow-ups/t1/draft", ask({ emailId: "e1" }))).status).toBe(status);
			expect(agent).not.toHaveBeenCalled();
		}
		const { call } = withMail(mail);
		expect((await call("/mailboxes/bob@x.test/follow-ups/t1/draft", ask({ emailId: "e1" }))).status).toBe(403);
	});
});
