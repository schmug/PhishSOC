// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

/**
 * Devices that asked for push notifications from this mailbox (migrations 39 and 40).
 * Pure functions over SqlLike, same pattern as `send-requests.ts`.
 */

import type { SqlLike } from "./catchall-intel";
import type { PushSubscriptionKeys } from "../lib/web-push";

/** Per person and mailbox. The oldest goes first, so a new phone always fits. */
export const MAX_PUSH_DEVICES = 10;

/**
 * A device stops after its person hasn't opened the app on it for this long.
 * Someone removed in Cloudflare Access can't come back to refresh it.
 */
export const PUSH_DEVICE_TTL_MS = 90 * 24 * 60 * 60 * 1000;

/** Until then new mail shows the sender and subject. After, only that mail came. */
export const PUSH_DETAILS_TTL_MS = 7 * 24 * 60 * 60 * 1000;

export interface PushDevice extends PushSubscriptionKeys {
	email: string;
	/** Access groups at the last visit, to check the mailbox ACL again before each push. */
	groups: string[];
	/** Also push new mail in the inbox, not only send requests. */
	newMail: boolean;
}

export function _savePushDeviceImpl(sql: SqlLike, device: PushDevice, nowMs: number): void {
	const email = device.email.toLowerCase();
	sql.exec(
		`INSERT INTO push_subscriptions (endpoint, p256dh, auth, email, access_groups, seen_at, new_mail)
		 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
		 ON CONFLICT(endpoint) DO UPDATE SET
		   p256dh = ?2, auth = ?3, email = ?4, access_groups = ?5, seen_at = ?6, new_mail = ?7`,
		device.endpoint,
		device.p256dh,
		device.auth,
		email,
		JSON.stringify(device.groups),
		nowMs,
		device.newMail ? 1 : 0,
	);
	sql.exec(
		`DELETE FROM push_subscriptions WHERE email = ?1 AND endpoint NOT IN (
		   SELECT endpoint FROM push_subscriptions WHERE email = ?1 ORDER BY seen_at DESC, rowid DESC LIMIT ?2)`,
		email,
		MAX_PUSH_DEVICES,
	);
}

/**
 * The person was let into the mailbox just now, with these groups. Only the
 * device they used counts as seen, so a lost phone still runs out.
 */
export function _refreshPushDevicesImpl(
	sql: SqlLike,
	email: string,
	groups: string[],
	endpoint: string | null,
	nowMs: number,
): void {
	sql.exec(
		`UPDATE push_subscriptions
		 SET access_groups = ?2, seen_at = CASE WHEN endpoint = ?3 THEN ?4 ELSE seen_at END
		 WHERE email = ?1`,
		email.toLowerCase(),
		JSON.stringify(groups),
		endpoint,
		nowMs,
	);
}

export function _listPushDevicesImpl(sql: SqlLike, nowMs: number): (PushDevice & { seenAt: number })[] {
	sql.exec(`DELETE FROM push_subscriptions WHERE seen_at < ?1`, nowMs - PUSH_DEVICE_TTL_MS);
	const rows = [
		...sql.exec<{ endpoint: string; p256dh: string; auth: string; email: string; access_groups: string; new_mail: number; seen_at: number }>(
			`SELECT endpoint, p256dh, auth, email, access_groups, new_mail, seen_at FROM push_subscriptions`,
		),
	];
	return rows.map(({ access_groups, new_mail, seen_at, ...r }) => ({
		...r,
		groups: JSON.parse(access_groups) as string[],
		newMail: new_mail === 1,
		seenAt: seen_at,
	}));
}

export function _deletePushDeviceImpl(sql: SqlLike, endpoint: string): void {
	sql.exec(`DELETE FROM push_subscriptions WHERE endpoint = ?1`, endpoint);
}
