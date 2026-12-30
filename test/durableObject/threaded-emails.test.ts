// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

/**
 * Threaded folder query + unified-inbox keyset cursor. Drives
 * _getThreadedEmailsImpl through a node:sqlite adapter (pattern:
 * test/durableObject/sidecar-state.test.ts).
 */

import { DatabaseSync } from "node:sqlite";
import { describe, expect, it } from "vitest";
import type { SqlLike } from "../../workers/durableObject/catchall-intel";
import { _countThreadedEmailsImpl, _getThreadedEmailsImpl } from "../../workers/durableObject/threaded-emails";

type Seed = { id: string; date: string; thread_id?: string; folder_id?: string; read?: number; subject?: string; created_by?: string; drafted_by?: string };

function makeDb(rows: Seed[]): SqlLike {
	const db = new DatabaseSync(":memory:");
	db.exec(`
		CREATE TABLE folders (id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE, is_deletable INTEGER NOT NULL DEFAULT 1);
		INSERT INTO folders (id, name, is_deletable) VALUES ('inbox','Inbox',0), ('sent','Sent',0), ('draft','Drafts',0);
		CREATE TABLE emails (
			id TEXT PRIMARY KEY, folder_id TEXT NOT NULL, subject TEXT, sender TEXT, recipient TEXT,
			date TEXT, read INTEGER DEFAULT 0, starred INTEGER DEFAULT 0, body TEXT,
			in_reply_to TEXT, email_references TEXT, thread_id TEXT,
			security_verdict TEXT, security_score INTEGER, snippet TEXT, intent TEXT, created_by TEXT DEFAULT 'user', drafted_by TEXT
		);
	`);
	const ins = db.prepare(
		`INSERT INTO emails (id, folder_id, subject, sender, recipient, date, read, starred, body, in_reply_to, email_references, thread_id, created_by, drafted_by)
		 VALUES (?, ?, ?, 'x@ext.test', 'me@a.test', ?, ?, 0, 'body', NULL, NULL, ?, ?, ?)`,
	);
	for (const r of rows) {
		ins.run(r.id, r.folder_id ?? "inbox", r.subject ?? `subject ${r.id}`, r.date, r.read ?? 0, r.thread_id ?? null, r.created_by ?? "user", r.drafted_by ?? null);
	}
	return {
		exec<T = Record<string, unknown>>(query: string, ...params: unknown[]): Iterable<T> {
			return db.prepare(query.trim()).all(...(params as never[])) as T[];
		},
	};
}

const T10 = "2026-09-01T10:00:00.000Z";
const T12 = "2026-09-01T12:00:00.000Z";

describe("_getThreadedEmailsImpl", () => {
	const flat = () => makeDb([{ id: "e-a", date: T10 }, { id: "e-b", date: T12 }, { id: "e-c", date: T12 }]);

	it("orders by date DESC then id DESC and honours offset without a cursor", () => {
		const sql = flat();
		expect(_getThreadedEmailsImpl(sql, { folder: "inbox", limit: 2, offset: 0 }).map((r) => r.id)).toEqual(["e-c", "e-b"]);
		expect(_getThreadedEmailsImpl(sql, { folder: "inbox", limit: 2, offset: 2 }).map((r) => r.id)).toEqual(["e-a"]);
	});

	it("names the AI that wrote the conversation's newest draft", () => {
		const author = (...drafts: Array<Partial<Seed>>) =>
			_getThreadedEmailsImpl(
				makeDb([
					{ id: "in", date: T10, thread_id: "t" },
					...drafts.map((d, i) => ({ id: `d${i}`, date: `2026-09-02T1${i}:00:00.000Z`, thread_id: "t", folder_id: "draft", ...d })),
				]),
				{ folder: "inbox", limit: 1, offset: 0 },
			)[0].draft_author;
		const desk = { created_by: "agent", drafted_by: "Support desk" };
		expect(author(desk)).toBe("Support desk");
		expect(author(desk, { created_by: "agent" })).toBe("AI");
		expect(author(desk, {})).toBeNull();
		expect(author()).toBeNull();
	});

	it("returns only rows strictly after the cursor", () => {
		const sql = flat();
		const q = (date: string, id: string) =>
			_getThreadedEmailsImpl(sql, { folder: "inbox", limit: 10, offset: 0, before: { date, id } }).map((r) => r.id);
		expect(q(T12, "e-c")).toEqual(["e-b", "e-a"]);
		expect(q(T12, "e-b")).toEqual(["e-a"]);
		expect(q(T10, "e-a")).toEqual([]);
	});

	it("ignores offset when a cursor is given", () => {
		const sql = flat();
		const rows = _getThreadedEmailsImpl(sql, { folder: "inbox", limit: 10, offset: 5, before: { date: T12, id: "e-c" } });
		expect(rows.map((r) => r.id)).toEqual(["e-b", "e-a"]);
	});

	it("keys the cursor on the conversation's latest in-folder message", () => {
		const sql = makeDb([
			{ id: "m1", date: "2026-09-01T09:00:00.000Z", thread_id: "t1", subject: "Hello" },
			{ id: "m2", date: "2026-09-01T11:00:00.000Z", thread_id: "t1", subject: "Re: Hello" },
			{ id: "x", date: T10 },
		]);
		const head = _getThreadedEmailsImpl(sql, { folder: "inbox", limit: 10, offset: 0 });
		expect(head.map((r) => [r.id, r.thread_count])).toEqual([["m2", 2], ["x", 1]]);
		const next = _getThreadedEmailsImpl(sql, {
			folder: "inbox",
			limit: 10,
			offset: 0,
			before: { date: "2026-09-01T11:00:00.000Z", id: "m2" },
		});
		expect(next.map((r) => r.id)).toEqual(["x"]);
	});

	const list = (sql: SqlLike) => _getThreadedEmailsImpl(sql, { folder: "inbox", limit: 10, offset: 0 });

	it("counts each message once when a thread's subject changes (#722)", () => {
		const sql = makeDb([
			{ id: "m1", date: T10, thread_id: "t1", subject: "Quote" },
			{ id: "m2", date: T12, thread_id: "t1", subject: "Invoice" },
		]);
		expect(list(sql).map((r) => [r.id, r.thread_count, r.thread_unread_count])).toEqual([["m2", 2, 2]]);
		expect(_countThreadedEmailsImpl(sql, "inbox")).toBe(1);
	});

	it("groups legacy rows without a thread by subject, and counts them the same way", () => {
		const sql = makeDb([
			{ id: "m1", date: T10, subject: "Hello" },
			{ id: "m2", date: T12, subject: "Re: Hello" },
			{ id: "m3", date: T12, subject: "" },
			{ id: "m4", date: T12, subject: "" },
		]);
		const rows = list(sql);
		expect(rows.map((r) => [r.id, r.thread_count])).toEqual([["m4", 1], ["m3", 1], ["m2", 2]]);
		expect(_countThreadedEmailsImpl(sql, "inbox")).toBe(rows.length);
	});

	it("shows the higher id when two messages of a thread share a time (#728)", () => {
		const sql = makeDb([
			{ id: "m2", date: T12, thread_id: "t1", subject: "Hello" },
			{ id: "m1", date: T12, thread_id: "t1", subject: "Hello" },
		]);
		expect(list(sql).map((r) => r.id)).toEqual(["m2"]);
	});

	it("needs a reply only when they answered us last, and flags drafts", () => {
		const newsletter = { id: "n1", date: T10, thread_id: "n", read: 1 };
		const ours = { id: "s1", date: T10, thread_id: "t1", folder_id: "sent", read: 1, subject: "Hi" };
		const theirs = { id: "r1", date: T12, thread_id: "t1", read: 1, subject: "Re: Hi" };
		const flags = (rows: Seed[]) => list(makeDb(rows)).map((r) => [r.id, r.needs_reply, r.has_draft]);
		expect(flags([newsletter, ours, theirs])).toEqual([["r1", true, false], ["n1", false, false]]);
		const draft = { id: "d1", date: "2026-09-01T13:00:00.000Z", thread_id: "t1", folder_id: "draft", read: 1, subject: "Re: Hi" };
		expect(flags([ours, theirs, draft])).toEqual([["r1", false, true]]);
	});

	it("returns the row's verdict (#721) and saves a plain-text snippet", () => {
		const sql = makeDb([{ id: "e", date: T10 }]);
		sql.exec(
			`UPDATE emails SET body = ?, security_verdict = '{"action":"tag"}', security_score = 40`,
			`<html><head><style>${".a{color:red}".repeat(200)}</style></head><body><p>Your order&nbsp;shipped &amp; is on its way</p></body></html>`,
		);
		expect(list(sql)[0]).toMatchObject({
			security_verdict: '{"action":"tag"}',
			security_score: 40,
			snippet: "Your order shipped & is on its way",
		});
		sql.exec(`UPDATE emails SET body = 'changed'`);
		expect(list(sql)[0].snippet).toBe("Your order shipped & is on its way");
	});
});
