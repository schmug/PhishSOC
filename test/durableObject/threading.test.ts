// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

/** Matching replies to conversations, on the real mailbox schema. */

import { DatabaseSync } from "node:sqlite";
import { describe, expect, it } from "vitest";
import type { SqlLike } from "../../workers/durableObject/catchall-intel";
import { applyMigrations, mailboxMigrations } from "../../workers/durableObject/migrations";
import {
	_findSentThreadForReplyImpl,
	_findThreadForReferencesImpl,
	_isKnownContactImpl,
	_setSentMessageIdImpl,
} from "../../workers/durableObject/threading";

type Row = { id: string; folder?: string; thread?: string | null; mid?: string; subject?: string; to?: string; date?: string };

function setup(migrations = mailboxMigrations) {
	const db = new DatabaseSync(":memory:");
	const sql: SqlLike = {
		exec<T = Record<string, unknown>>(query: string, ...params: unknown[]): Iterable<T> {
			if (params.length === 0 && /;\s*\S/.test(query.trim())) {
				db.exec(query);
				return [];
			}
			return db.prepare(query.trim()).all(...(params as never[])) as T[];
		},
	};
	const migrate = (m: typeof mailboxMigrations) => applyMigrations(sql as never, m);
	migrate(migrations);
	const add = (r: Row) =>
		sql.exec(
			`INSERT INTO emails (id, folder_id, subject, sender, recipient, date, thread_id, message_id, raw_headers)
			 VALUES (?, ?, ?, 'x@ext.test', ?, ?, ?, ?, ?)`,
			r.id, r.folder ?? "inbox", r.subject ?? "Hi", r.to ?? "me@a.test", r.date ?? "2026-12-01T00:00:00.000Z",
			r.thread === undefined ? r.id : r.thread, r.mid ?? null, `[{"key":"message-id","value":"<${r.mid}>"}]`,
		);
	const thread = (id: string) => [...sql.exec<{ t: string }>(`SELECT thread_id AS t FROM emails WHERE id = ?`, id)][0].t;
	return { sql, add, thread, migrate };
}

describe("finding the conversation a reply belongs to", () => {
	it("prefers In-Reply-To, then the newest reference", () => {
		const { sql, add } = setup();
		add({ id: "a", mid: "a@x" });
		add({ id: "b", mid: "b@x" });
		expect(_findThreadForReferencesImpl(sql, "a@x", ["b@x"])).toBe("a");
		expect(_findThreadForReferencesImpl(sql, "gone@x", ["a@x", "b@x"])).toBe("b");
		expect(_findThreadForReferencesImpl(sql, null, ["gone@x"])).toBeNull();
	});

	it("never joins a conversation through quarantined or spam mail", () => {
		const { sql, add } = setup();
		add({ id: "q", mid: "q@x", folder: "quarantine" });
		add({ id: "s", mid: "s@x", folder: "spam" });
		expect(_findThreadForReferencesImpl(sql, "q@x", ["s@x"])).toBeNull();
	});

	it("matches older sent mail by recipient and subject", () => {
		const { sql, add } = setup();
		add({ id: "s", folder: "sent", subject: "Press kit", to: "Dana@News.test, b@x.test" });
		const find = (subject: string, from: string, since = "2026-11-01T00:00:00.000Z") =>
			_findSentThreadForReplyImpl(sql, subject, from, since);
		expect(find("RE: press kit", "dana@news.test")).toBe("s");
		expect(find("Re: press kit", "eve@news.test")).toBeNull();
		expect(find("Re: other", "dana@news.test")).toBeNull();
		expect(find("Re: ", "dana@news.test")).toBeNull();
		expect(find("Re: press kit", "dana@news.test", "2026-12-02T00:00:00.000Z")).toBeNull();
	});

	it("stores the assigned Message-ID on sent mail only", () => {
		const { sql, add } = setup();
		add({ id: "s", folder: "sent", mid: "ours@a.test" });
		add({ id: "i", mid: "theirs@x" });
		_setSentMessageIdImpl(sql, "s", "real@a.test");
		_setSentMessageIdImpl(sql, "i", "real@a.test");
		const rows = [...sql.exec(`SELECT id, message_id, raw_headers FROM emails ORDER BY id`)];
		expect(rows).toMatchObject([
			{ id: "i", message_id: "theirs@x" },
			{ id: "s", message_id: "real@a.test", raw_headers: '[{"key":"message-id","value":"<real@a.test>"}]' },
		]);
	});

	it("knows people we wrote to and conversations we took part in", () => {
		const { sql, add } = setup();
		sql.exec(`INSERT INTO recipient_graph (address, domain, send_count, first_sent, last_sent) VALUES (?, 'x.test', 1, '', '')`, "dana@x.test");
		add({ id: "s", folder: "sent", thread: "t" });
		add({ id: "cold" });
		expect(_isKnownContactImpl(sql, "Dana@x.test", null)).toBe(true);
		expect(_isKnownContactImpl(sql, "eve@x.test", "t")).toBe(true);
		expect(_isKnownContactImpl(sql, "eve@x.test", "cold")).toBe(false);
	});
});

describe("migration 42 joins split conversations", () => {
	it("moves replies to the conversation they answered and leaves the rest", () => {
		const at = mailboxMigrations.findIndex((m) => m.name === "42_join_split_threads");
		const { add, thread, migrate } = setup(mailboxMigrations.slice(0, at));
		add({ id: "root", mid: "root@x" });
		add({ id: "reply", mid: "r2@x", thread: "root@x" });
		add({ id: "foreign", mid: "f@x", thread: "elsewhere@x" });
		add({ id: "bad", mid: "bad@x", thread: "root@x", folder: "quarantine" });
		migrate(mailboxMigrations);
		expect([thread("root"), thread("reply"), thread("foreign"), thread("bad")]).toEqual(["root", "root", "elsewhere@x", "root@x"]);
	});
});
