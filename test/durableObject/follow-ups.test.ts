// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

/** Follow-ups and the agent log, on the real mailbox schema. */

import { DatabaseSync } from "node:sqlite";
import { describe, expect, it } from "vitest";
import type { SqlLike } from "../../workers/durableObject/catchall-intel";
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
} from "../../workers/durableObject/follow-ups";
import { applyMigrations, mailboxMigrations } from "../../workers/durableObject/migrations";

const day = (d: number) => `2026-12-${String(d).padStart(2, "0")}T12:00:00.000Z`;
const ms = (d: number) => Date.parse(day(d));
const me = { name: "me@a.test", agent: false };
const bot = { name: "Bot", agent: true };

function setup() {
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
	applyMigrations(sql as never, mailboxMigrations);
	const add = (id: string, folder: string, d: number, thread: string | null = "t") =>
		sql.exec(
			`INSERT INTO emails (id, folder_id, subject, sender, date, thread_id) VALUES (?, ?, 'Quote', 'x@ext.test', ?, ?)`,
			id, folder, day(d), thread,
		);
	const move = (id: string, folder: string) => sql.exec(`UPDATE emails SET folder_id = ? WHERE id = ?`, folder, id);
	/** "now:reason" or "later:reason" for thread t, null when it isn't listed. */
	const status = (d: number, auto = true) => {
		const l = _listFollowUpsImpl(sql, ms(d), auto);
		const now = l.now.find((i) => i.thread_id === "t");
		const later = l.later.find((i) => i.thread_id === "t");
		return now ? `now:${now.reason}` : later ? `later:${later.reason}` : null;
	};
	return { sql, add, move, status };
}

describe("conversations nobody set anything on", () => {
	it("lists an unanswered reply until it is answered, filed or old", () => {
		const { add, move, status } = setup();
		add("a", "sent", 1);
		expect(status(2)).toBeNull();
		add("b", "inbox", 3);
		expect(status(4)).toBe("now:replied");
		expect(status(4, false)).toBeNull();
		expect(status(20)).toBeNull();
		move("b", "archive");
		expect(status(4)).toBeNull();
		move("b", "inbox");
		add("c", "sent", 5);
		expect(status(6)).toBeNull();
	});

	it("leaves out first messages and quarantined replies", () => {
		const { sql, add, status } = setup();
		add("n", "inbox", 1, "newsletter");
		add("a", "sent", 1);
		add("q", "quarantine", 2);
		expect(status(3)).toBeNull();
		expect(_listFollowUpsImpl(sql, ms(3), true).now).toEqual([]);
	});

	it("shows a waiting draft and opens the message it answers", () => {
		const { sql, add } = setup();
		add("a", "sent", 1);
		add("b", "inbox", 2);
		add("d", "draft", 3);
		expect(_listFollowUpsImpl(sql, ms(4), true).now[0]).toMatchObject({ email_id: "b", has_draft: true });
	});
});

describe("first messages from people", () => {
	const label = (sql: SqlLike, id: string, intent: string | null, action = "allow") =>
		sql.exec(`UPDATE emails SET intent = ?, security_verdict = ? WHERE id = ?`, intent, JSON.stringify({ action }), id);

	it("lists someone who wants an answer until we write back, file it or finish it", () => {
		const { sql, add, move, status } = setup();
		add("a", "inbox", 1);
		label(sql, "a", "help");
		expect(status(2)).toBe("now:asked");
		expect(_listFollowUpsImpl(sql, ms(2), true).now[0]).toMatchObject({ email_id: "a", intent: "help" });
		expect(status(2, false)).toBeNull();
		move("a", "archive");
		expect(status(2)).toBeNull();
		move("a", "inbox");
		_setFollowUpImpl(sql, "t", { state: "done" }, me, ms(2));
		expect(status(3)).toBeNull();
		add("b", "inbox", 4);
		expect(status(5)).toBe("now:replied");
		add("c", "sent", 6);
		expect(status(7)).toBeNull();
	});

	it.each([
		["a pitch", "pitch", "allow"],
		["a notice", "notice", "allow"],
		["mail that was never sorted", null, "allow"],
		["flagged mail", "press", "tag"],
	])("leaves out %s", (_, intent, action) => {
		const { sql, add, status } = setup();
		add("a", "inbox", 1);
		label(sql, "a", intent, action);
		expect(status(2)).toBeNull();
	});

	it("survives a verdict that isn't JSON", () => {
		const { sql, add, status } = setup();
		add("a", "inbox", 1);
		sql.exec(`UPDATE emails SET intent = 'help', security_verdict = 'oops' WHERE id = 'a'`);
		expect(status(2)).toBeNull();
	});
});

describe("follow-ups that were set", () => {
	it("a to-do stays until we answer", () => {
		const { sql, add, status } = setup();
		add("a", "inbox", 1);
		_setFollowUpImpl(sql, "t", { state: "todo" }, me, ms(2));
		expect(status(3)).toBe("now:flagged");
		add("b", "sent", 4);
		expect(status(5)).toBeNull();
	});

	it("a reminder hides a conversation until its date, even when it is archived or answered", () => {
		const { sql, add, move, status } = setup();
		add("a", "inbox", 1);
		_setFollowUpImpl(sql, "t", { state: "todo", dueAt: day(10) }, me, ms(2));
		move("a", "archive");
		expect(status(3)).toBe("later:scheduled");
		add("b", "sent", 4);
		expect(status(5)).toBe("later:scheduled");
		expect(status(11)).toBe("now:due");
		add("c", "sent", 12);
		expect(status(13)).toBeNull();
	});

	it("waiting turns into no reply at its date, and writing again starts a new wait", () => {
		const { sql, add, status } = setup();
		add("a", "sent", 1);
		_setFollowUpImpl(sql, "t", { state: "waiting", dueAt: day(5) }, me, ms(1));
		expect(status(4)).toBe("later:waiting");
		expect(status(6)).toBe("now:no_reply");
		add("b", "sent", 7);
		expect(status(8)).toBe("later:waiting");
	});

	it.each(["done", "waiting", "todo"] as const)("a new reply brings back %s", (state) => {
		const { sql, add, move, status } = setup();
		add("a", "inbox", 1);
		_setFollowUpImpl(sql, "t", { state, dueAt: day(20) }, me, ms(2));
		add("b", "inbox", 3);
		expect(status(4, false)).toBe("now:replied");
		// A deep scan can still pull it out.
		move("b", "quarantine");
		expect(status(4, false)).toBe({ done: null, waiting: "later:waiting", todo: "later:scheduled" }[state]);
	});

	it("keeps the note when none is given, and refuses unknown or junk conversations", () => {
		const { sql, add } = setup();
		add("a", "inbox", 1);
		add("s", "spam", 1, "junk");
		add("old", "inbox", 1, null);
		_setFollowUpImpl(sql, "t", { state: "todo", note: "Ask for the PO" }, me, ms(2));
		_setFollowUpImpl(sql, "t", { state: "waiting" }, bot, ms(3));
		expect(_getFollowUpImpl(sql, "t")).toMatchObject({ note: "Ask for the PO", state: "waiting", set_by: "Bot" });
		expect(_setFollowUpImpl(sql, "junk", { state: "todo" }, me, ms(2))).toBe(false);
		expect(_setFollowUpImpl(sql, "nope", { state: "todo" }, me, ms(2))).toBe(false);
		expect(_setFollowUpImpl(sql, "old", { state: "todo" }, me, ms(2))).toBe(true);
	});
});

describe("reminders", () => {
	it("are taken once, and not when a reply came first", () => {
		const { sql, add } = setup();
		add("a", "sent", 1);
		add("u", "sent", 1, "u");
		_setFollowUpImpl(sql, "t", { state: "waiting", dueAt: "2026-12-05T07:00:00-05:00" }, me, ms(1));
		_setFollowUpImpl(sql, "u", { state: "waiting", dueAt: day(5) }, me, ms(1));
		add("r", "inbox", 3, "u");
		expect(_nextFollowUpDueImpl(sql)).toBe(ms(5));
		expect(_takeDueFollowUpsImpl(sql, ms(4))).toEqual([]);
		expect(_takeDueFollowUpsImpl(sql, ms(5)).map((i) => i.thread_id)).toEqual(["t"]);
		expect(_takeDueFollowUpsImpl(sql, ms(6))).toEqual([]);
		expect(_nextFollowUpDueImpl(sql)).toBeNull();
	});
});

describe("the agent log", () => {
	const latest = (sql: SqlLike) => _listAgentActionsImpl(sql, 0)[0];

	it("undoes a move once, and only while the mail is where the agent put it", () => {
		const { sql, add, move } = setup();
		add("a", "inbox", 1);
		const act = () => {
			const before = _getActionTargetImpl(sql, "a");
			move("a", "archive");
			_recordAgentActionImpl(sql, { actor: "Bot", action: "move", emailId: "a", detail: "archive", before }, ms(2));
		};
		act();
		expect(latest(sql)).toMatchObject({ actor: "Bot", subject: "Quote", can_undo: true, undone: false });
		expect(_undoAgentActionImpl(sql, latest(sql).id)).toBe(true);
		expect(_getActionTargetImpl(sql, "a")?.folder_id).toBe("inbox");
		expect(_undoAgentActionImpl(sql, latest(sql).id)).toBe(false);
		act();
		move("a", "trash");
		expect(_undoAgentActionImpl(sql, latest(sql).id)).toBe(false);
		expect(_getActionTargetImpl(sql, "a")?.folder_id).toBe("trash");
	});

	it("restores the follow-up an agent replaced, unless someone changed it since", () => {
		const { sql, add } = setup();
		add("a", "inbox", 1);
		const byAgent = (d: number) => {
			const previousFollowUp = _getFollowUpImpl(sql, "t");
			_setFollowUpImpl(sql, "t", { state: "done" }, bot, ms(d));
			_recordAgentActionImpl(sql, { actor: "Bot", action: "follow_up", threadId: "t", detail: "done", previousFollowUp }, ms(d));
		};
		_setFollowUpImpl(sql, "t", { state: "todo", note: "Mine" }, me, ms(2));
		byAgent(3);
		expect(_undoAgentActionImpl(sql, latest(sql).id)).toBe(true);
		expect(_getFollowUpImpl(sql, "t")).toMatchObject({ state: "todo", note: "Mine", set_by: "me@a.test" });
		byAgent(4);
		_setFollowUpImpl(sql, "t", { state: "waiting" }, me, ms(5));
		expect(_undoAgentActionImpl(sql, latest(sql).id)).toBe(false);
	});

	it("skips actions that changed nothing and keeps the last 500", () => {
		const { sql, add } = setup();
		add("a", "inbox", 1);
		const before = _getActionTargetImpl(sql, "a");
		_recordAgentActionImpl(sql, { actor: "Bot", action: "mark", emailId: "a", detail: "unread", before }, ms(2));
		expect(_listAgentActionsImpl(sql, 0)).toEqual([]);
		for (let i = 0; i < 510; i++) _recordAgentActionImpl(sql, { actor: "Bot", action: "draft", emailId: "a" }, ms(2));
		expect(_listAgentActionsImpl(sql, 0, 1000)).toHaveLength(500);
	});
});

it("says when a draft holds several answers", () => {
	const { sql, add } = setup();
	add("a", "sent", 1);
	add("b", "inbox", 3);
	add("d", "draft", 4);
	const item = () => _listFollowUpsImpl(sql, ms(5), true).now[0];
	expect(item()).toMatchObject({ has_draft: true, has_choice: false });
	sql.exec(`UPDATE emails SET draft_options = '{}' WHERE id = ?`, "d");
	expect(item()).toMatchObject({ has_draft: true, has_choice: true });
});
