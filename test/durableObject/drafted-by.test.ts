// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

/** Migration 47 names the author of drafts the agent log still knows. */

import { DatabaseSync } from "node:sqlite";
import { expect, it } from "vitest";
import { applyMigrations, mailboxMigrations } from "../../workers/durableObject/migrations";

it("fills in drafted_by from the agent log, for AI mail only", () => {
	const db = new DatabaseSync(":memory:");
	const sql = {
		exec(query: string, ...params: unknown[]) {
			if (params.length === 0 && /;\s*\S/.test(query.trim())) {
				db.exec(query);
				return [];
			}
			return db.prepare(query.trim()).all(...(params as never[]));
		},
	};
	const at = mailboxMigrations.findIndex((m) => m.name === "47_drafted_by");
	applyMigrations(sql as never, mailboxMigrations.slice(0, at));
	const add = (id: string, by: string) =>
		sql.exec(`INSERT INTO emails (id, folder_id, subject, created_by) VALUES (?, 'draft', 's', ?)`, id, by);
	const log = (id: string, actor: string, action: string) =>
		sql.exec(`INSERT INTO agent_actions (at, actor, action, email_id) VALUES ('2026-12-30', ?, ?, ?)`, actor, action, id);
	add("desk", "agent");
	log("desk", "Support desk", "draft");
	log("desk", "Other", "mark");
	add("built-in", "agent");
	log("built-in", "Assistant", "draft");
	add("older", "agent");
	add("mine", "user");
	log("mine", "Other", "move");
	applyMigrations(sql as never, mailboxMigrations);
	const rows = sql.exec(`SELECT id, drafted_by FROM emails ORDER BY id`) as Array<{ id: string; drafted_by: string | null }>;
	expect(Object.fromEntries(rows.map((r) => [r.id, r.drafted_by]))).toEqual({
		"built-in": "Assistant", desk: "Support desk", mine: null, older: null,
	});
});
