// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

import { domainFromMailboxId, domainSettingsKey } from "./domain-settings";
import { orgSettingsKey } from "./org-settings";

export interface TieredSetting<T> {
	/** Pick the setting out of one tier's blob. Null = not set here, ask the next tier. */
	read: (blob: unknown) => T | null;
	/** Used when a tier can't be read or parsed. Pick the safe value. */
	onFailure: T;
}

/** Domain and org reads, shared across mailboxes when passed to several calls for the same setting. */
export type TierReads<T> = Map<string, Promise<T | null>>;

/**
 * Resolve one setting `mailbox > domain > org` for a mailbox. `value` is null
 * when no tier sets it, so the caller applies its own default. Returns null
 * when the mailbox doesn't exist.
 *
 * For settings that grant something. It reads R2 directly because the cached
 * settings helpers turn a failed read into "nothing set", which would replace a
 * stricter value with a looser tier or the default.
 */
export async function resolveTieredSetting<T>(
	bucket: Pick<R2Bucket, "get">,
	mailboxId: string,
	setting: TieredSetting<T>,
	tierReads: TierReads<T> = new Map(),
): Promise<{ value: T | null } | null> {
	const readTier = (key: string) => {
		let pending = tierReads.get(key);
		if (!pending) {
			pending = bucket
				.get(key)
				.then(async (obj) => (obj ? setting.read(await obj.json()) : null))
				.catch(() => setting.onFailure);
			tierReads.set(key, pending);
		}
		return pending;
	};

	const obj = await bucket.get(`mailboxes/${mailboxId}.json`);
	if (!obj) return null;
	const own = await obj.json().then(setting.read).catch(() => setting.onFailure);
	if (own !== null) return { value: own };
	const domain = domainFromMailboxId(mailboxId);
	const fromDomain = domain ? await readTier(domainSettingsKey(domain)) : null;
	return { value: fromDomain ?? (await readTier(orgSettingsKey())) };
}
