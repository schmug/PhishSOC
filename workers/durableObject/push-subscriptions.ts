// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

/**
 * Devices that asked for push notifications from this mailbox (migration 39).
 * Pure functions over SqlLike, same pattern as `send-requests.ts`.
 */

import type { SqlLike } from "./catchall-intel";
import type { PushSubscriptionKeys } from "../lib/web-push";

/** Per person and mailbox. The oldest goes first, so a new phone always fits. */
export const MAX_PUSH_DEVICES = 10;

/**
 * A device stops after its person hasn't opened the mailbox for this long.
 * Someone removed in Cloudflare Access can't come back to refresh it.
 */
export const PUSH_DEVICE_TTL_MS = 90 * 24 * 60 * 60 * 1000;

export interface PushDevice extends PushSubscriptionKeys {
	email: string;
	/** Access groups at the last visit, to check the mailbox ACL again before each push. */
	groups: string[];
}

export function _savePushDeviceImpl(sql: SqlLike, device: PushDevice, nowMs: number): void {
	const email = device.email.toLowerCase();
	sql.exec(
		`INSERT INTO push_subscriptions (endpoint, p256dh, auth, email, access_groups, seen_at)
		 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
		 ON CONFLICT(endpoint) DO UPDATE SET
		   p256dh = ?2, auth = ?3, email = ?4, access_groups = ?5, seen_at = ?6`,
		device.endpoint,
		device.p256dh,
		device.auth,
		email,
		JSON.stringify(device.groups),
		nowMs,
	);
	sql.exec(
		`DELETE FROM push_subscriptions WHERE email = ?1 AND endpoint NOT IN (
		   SELECT endpoint FROM push_subscriptions WHERE email = ?1 ORDER BY seen_at DESC, rowid DESC LIMIT ?2)`,
		email,
		MAX_PUSH_DEVICES,
	);
}

/** The person was let into the mailbox just now, with these groups. */
export function _refreshPushDevicesImpl(sql: SqlLike, email: string, groups: string[], nowMs: number): void {
	sql.exec(
		`UPDATE push_subscriptions SET access_groups = ?2, seen_at = ?3 WHERE email = ?1`,
		email.toLowerCase(),
		JSON.stringify(groups),
		nowMs,
	);
}

export function _listPushDevicesImpl(sql: SqlLike, nowMs: number): PushDevice[] {
	sql.exec(`DELETE FROM push_subscriptions WHERE seen_at < ?1`, nowMs - PUSH_DEVICE_TTL_MS);
	const rows = [
		...sql.exec<{ endpoint: string; p256dh: string; auth: string; email: string; access_groups: string }>(
			`SELECT endpoint, p256dh, auth, email, access_groups FROM push_subscriptions`,
		),
	];
	return rows.map(({ access_groups, ...r }) => ({ ...r, groups: JSON.parse(access_groups) as string[] }));
}

export function _deletePushDeviceImpl(sql: SqlLike, endpoint: string): void {
	sql.exec(`DELETE FROM push_subscriptions WHERE endpoint = ?1`, endpoint);
}
