// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

/** Searching several mailboxes at once, for check_mail and search_emails. */

import { getMailboxStub } from "../lib/email-helpers";
import type { Env } from "../types";
import { toAgentListItem } from "./scope";

export interface MailFilters {
	query?: string;
	folder?: string;
	from?: string;
	to?: string;
	subject?: string;
	date_start?: string;
	date_end?: string;
	is_read?: boolean;
	has_attachment?: boolean;
}

type SearchStub = {
	searchEmails(o: MailFilters & { page?: number; limit?: number }): Promise<Array<Record<string, unknown>>>;
	countSearchResults(o: MailFilters): Promise<number>;
};

/**
 * Newest matches across mailboxes, each row carrying its mailbox. A mailbox
 * that fails is named in `unavailable`, so a client never takes a partial
 * answer for a complete one.
 */
export async function searchMailboxes(env: Env, mailboxIds: string[], filters: MailFilters, limit: number) {
	const settled = await Promise.allSettled(
		mailboxIds.map(async (id) => {
			const stub = getMailboxStub(env, id) as unknown as SearchStub;
			const [rows, count] = await Promise.all([
				stub.searchEmails({ ...filters, page: 1, limit }),
				stub.countSearchResults(filters),
			]);
			return { rows, count };
		}),
	);
	const rows: Array<Record<string, unknown>> = [];
	const counts: Record<string, number> = {};
	const unavailable: string[] = [];
	let total = 0;
	settled.forEach((r, i) => {
		const mailbox = mailboxIds[i];
		if (r.status === "rejected") {
			console.error("mcp search failed:", (r.reason as Error)?.message);
			unavailable.push(mailbox);
			return;
		}
		total += r.value.count;
		if (r.value.count > 0) counts[mailbox] = r.value.count;
		for (const row of r.value.rows) rows.push({ mailbox, ...row });
	});
	const newestFirst = (a: Record<string, unknown>, b: Record<string, unknown>) =>
		String(b.date ?? "").localeCompare(String(a.date ?? ""));
	return {
		total,
		counts,
		emails: rows.sort(newestFirst).slice(0, limit).map(toAgentListItem),
		...(unavailable.length > 0 ? { unavailable } : {}),
	};
}

/** Stored dates are ISO-8601 in UTC and compare as text, so any other form has to be converted. */
export function toStoredDate(value: string | undefined): string | undefined {
	return value === undefined ? undefined : new Date(value).toISOString();
}
