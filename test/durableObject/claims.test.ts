// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

/** One agent at a time answers a conversation, on the real mailbox schema. */

import { DatabaseSync } from "node:sqlite";
import { describe, expect, it } from "vitest";
import { AgentName, CLAIM_TTL_MS } from "../../shared/follow-up";
import type { SqlLike } from "../../workers/durableObject/catchall-intel";
import { _claimImpl, _clearClaimImpl, _getClaimImpl, _releaseClaimImpl, type ClaimTarget } from "../../workers/durableObject/claims";
import { _listFollowUpsImpl, _setFollowUpImpl } from "../../workers/durableObject/follow-ups";
import { applyMigrations, mailboxMigrations } from "../../workers/durableObject/migrations";
import { _createSendRequestImpl, _decideSendRequestImpl, SEND_REQUEST_SENDING_TIMEOUT_MS } from "../../workers/durableObject/send-requests";

const T0 = Date.parse("2026-12-30T12:00:00.000Z");
const LATER = T0 + CLAIM_TTL_MS;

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
	const add = (id: string, folder: string, at: number, thread: string | null = "t") =>
		sql.exec(
			`INSERT INTO emails (id, folder_id, subject, sender, date, thread_id) VALUES (?, ?, 'Key?', 'x@ext.test', ?, ?)`,
			id, folder, new Date(at).toISOString(), thread,
		);
	add("in", "inbox", T0 - 1000);
	const claim = (agent: string, at = T0, target: ClaimTarget = { threadId: "t" }) =>
		_claimImpl(sql, [target], agent, at);
	const request = (threadId = "t", agent: string | undefined = "Support desk") => {
		const r = _createSendRequestImpl(
			sql,
			{
				id: "r", to: "x@ext.test", cc: null, bcc: null, subject: "Re", body: "<p>hi</p>", attachments: [],
				originalRef: "in", inReplyTo: null, references: [], threadId, dedupeKey: "k", requestedBy: null, agent,
			},
			T0,
		);
		expect(r.ok).toBe(true);
	};
	return { sql, add, claim, request };
}

describe("claims", () => {
	it("keeps a second agent out until the first goes quiet", () => {
		const { claim } = setup();
		expect(claim("Support desk")).toMatchObject({ status: "claimed", thread_id: "t", has_draft: false, already_answered: false });
		expect(claim("Press desk", LATER - 1)).toEqual({ status: "held", by: "Support desk", until: new Date(LATER).toISOString() });
		expect(claim("Press desk", LATER)).toMatchObject({ status: "claimed" });
		expect(claim("Support desk", LATER)).toMatchObject({ status: "held", by: "Press desk" });
	});

	it("lasts longer each time its agent uses it, whatever the case of the name", () => {
		const { claim } = setup();
		claim("Support desk");
		expect(claim("support desk", LATER - 1)).toMatchObject({ status: "claimed" });
		expect(claim("Press desk", LATER)).toMatchObject({ status: "held" });
	});

	it("is the same claim by conversation or by any of its emails", () => {
		const { add, claim } = setup();
		add("in2", "inbox", T0);
		add("alone", "inbox", T0, null);
		claim("Support desk", T0, { emailId: "in2" });
		expect(claim("Press desk", T0, { emailId: "in" })).toMatchObject({ status: "held" });
		claim("Support desk", T0, { emailId: "alone" });
		expect(claim("Press desk", T0, { threadId: "alone" })).toMatchObject({ status: "held" });
		expect(claim("Press desk", T0, { emailId: "nope" })).toEqual({ status: "not_found" });
	});

	it("holds past its expiry, a release and a person freeing it, while an answer waits for approval", () => {
		const { sql, claim, request } = setup();
		claim("Support desk");
		request();
		const held = { status: "held", by: "Support desk", until: null };
		expect(claim("Press desk", LATER)).toEqual(held);
		expect(_getClaimImpl(sql, "t", LATER)).toEqual({ agent: "Support desk", expires_at: null });
		expect(_releaseClaimImpl(sql, "t", "Support desk", T0 + 1)).toBe(true);
		expect(claim("Press desk", T0 + 2)).toEqual(held);
		_clearClaimImpl(sql, "t");
		expect(claim("Press desk", T0 + 2)).toEqual(held);
		expect(claim("Support desk", LATER)).toMatchObject({ status: "claimed", awaiting_approval: true });
		_decideSendRequestImpl(sql, "r", { status: "denied", by: "me@a.test" }, LATER);
		expect(claim("Press desk", LATER + CLAIM_TTL_MS)).toMatchObject({ status: "claimed", awaiting_approval: false });
	});

	it("lets go of a send that was interrupted", () => {
		const { sql, claim, request } = setup();
		request();
		_decideSendRequestImpl(sql, "r", { status: "sending", by: "me@a.test" }, T0);
		expect(claim("Press desk", T0 + SEND_REQUEST_SENDING_TIMEOUT_MS - 1)).toMatchObject({ status: "held" });
		expect(claim("Press desk", T0 + SEND_REQUEST_SENDING_TIMEOUT_MS)).toMatchObject({ status: "claimed" });
	});

	it("takes several conversations together or none", () => {
		const { sql, add, claim } = setup();
		add("b", "inbox", T0, "u");
		claim("Press desk", T0, { threadId: "u" });
		expect(_claimImpl(sql, [{ emailId: "in" }, { threadId: "u" }], "Support desk", T0)).toMatchObject({ status: "held" });
		expect(_getClaimImpl(sql, "t", T0)).toBeNull();
	});

	it("is not held by a request in another conversation", () => {
		const { claim, request } = setup();
		claim("Support desk");
		request("other");
		expect(claim("Press desk", LATER)).toMatchObject({ status: "claimed" });
	});

	it("says what is there already", () => {
		const { sql, add, claim } = setup();
		add("out", "sent", T0);
		add("d", "draft", T0 + 1);
		expect(claim("Support desk")).toMatchObject({ has_draft: true, already_answered: true });
		add("in2", "inbox", T0 + 2);
		expect(claim("Support desk")).toMatchObject({ already_answered: false });
		sql.exec(`UPDATE emails SET folder_id = 'spam' WHERE id = 'in2'`);
		expect(claim("Support desk")).toMatchObject({ already_answered: true });
	});

	it("says what was decided, until they write again", () => {
		const { sql, add, claim } = setup();
		expect(claim("Support desk")).toMatchObject({ follow_up: null });
		_setFollowUpImpl(sql, "t", { state: "done", note: "Sales pitch" }, { name: "Claude", agent: true }, T0);
		expect(claim("Support desk")).toMatchObject({ follow_up: { state: "done", note: "Sales pitch", set_by: "Claude" } });
		add("in2", "inbox", T0 + 1);
		expect(claim("Support desk")).toMatchObject({ follow_up: null });
	});

	it("only its own agent can release it, and a person can free it", () => {
		const { sql, claim } = setup();
		claim("Support desk");
		expect(_releaseClaimImpl(sql, "t", "Press desk", T0)).toBe(false);
		expect(_getClaimImpl(sql, "t", T0)?.agent).toBe("Support desk");
		_clearClaimImpl(sql, "t");
		expect(claim("Press desk")).toMatchObject({ status: "claimed" });
	});

	it("shows on the work list until it expires", () => {
		const { sql, add, claim } = setup();
		add("out", "sent", T0 - 2000);
		claim("Support desk");
		expect(_listFollowUpsImpl(sql, T0, true).now[0]).toMatchObject({ thread_id: "t", claimed_by: "Support desk" });
		expect(_listFollowUpsImpl(sql, LATER, true).now[0].claimed_by).toBeNull();
	});
});

describe("agent names", () => {
	it("are cleaned, and must tell agents apart", () => {
		expect(AgentName.parse(" Support  <b>desk ")).toBe("Support bdesk");
		expect(AgentName.parse("support@dungelo.com")).toBe("support@dungelo.com");
		expect(AgentName.parse("Claude support desk")).toBe("Claude support desk");
		for (const bad of ["", "<>", "Claude", "claude code", "claude-code", "Claude Desktop", "Claude.", "Agent", "x".repeat(41)]) {
			expect(AgentName.safeParse(bad).success).toBe(false);
		}
	});
});
