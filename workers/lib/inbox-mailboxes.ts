// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

/** What selectInboxMailboxes needs to know about every mailbox. Shared by All inboxes and Today. */

import type { Env } from "../types";
import { listMailboxes } from "./email-helpers";
import { readMailboxAcl } from "./mailbox-acl";
import { sidecarConfigOf } from "./sidecar-config";
import type { InboxMailboxFlags } from "./unified-inbox";

export async function readInboxMailboxes(env: Env) {
	const mailboxes = await listMailboxes(env.BUCKET);
	const [acls, flags] = await Promise.all([
		Promise.all(mailboxes.map((m) => readMailboxAcl(env, m.id))),
		Promise.all(
			mailboxes.map(async (m): Promise<InboxMailboxFlags | null> => {
				// Read the mailbox tier blob directly: getMailboxSettings swallows R2
				// and JSON errors and returns {}, which would read as "not a honeypot,
				// not hidden" and leak lure mail into the list. All three flags live
				// on the mailbox tier only. A missing blob (deleted since the list
				// call) also counts as unreadable.
				try {
					const obj = await env.BUCKET.get(`mailboxes/${m.id}.json`);
					if (!obj) throw new Error("settings blob missing");
					const raw = (await obj.json()) as {
						honeypot?: { enabled?: boolean };
						hideFromAllInboxes?: unknown;
					} | null;
					return {
						honeypot: !!raw?.honeypot?.enabled,
						sidecar: !!sidecarConfigOf(raw),
						hidden: raw?.hideFromAllInboxes === true,
					};
				} catch (err) {
					console.error("inbox-mailboxes: settings read failed:", m.id, (err as Error)?.message);
					return null;
				}
			}),
		),
	]);
	return { mailboxes, acls, flags };
}
