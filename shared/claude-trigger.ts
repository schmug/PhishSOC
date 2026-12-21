// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

import { z } from "zod";

/**
 * Worker Secret name prefix for Claude scheduled-task triggers. The secret
 * holds `{"url": "...", "token": "..."}`; settings store only its name, because
 * the settings GET endpoints return these blobs to the client. The prefix stops
 * a settings write from naming an unrelated secret.
 */
export const CLAUDE_TRIGGER_SECRET_PREFIX = "CLAUDE_TRIGGER_";

/** Runs one mailbox may start per hour when `maxPerHour` is unset. */
export const DEFAULT_CLAUDE_TRIGGER_MAX_PER_HOUR = 10;

/** Anthropic accepts at most 30 fires per hour for one scheduled task. */
export const CLAUDE_TRIGGER_MAX_PER_HOUR_LIMIT = 30;

/**
 * "Start Claude on new mail", settable at the org, domain and mailbox tier.
 * The most specific tier wins as a whole block. Absent = inherit,
 * `{enabled:false}` = off for this scope, `{enabled:true, secretName}` = on.
 */
export const ClaudeTriggerSettings = z
	.object({
		enabled: z.boolean().optional(),
		/** Name of the Worker Secret holding the fire URL and token. */
		secretName: z
			.string()
			.min(1)
			.startsWith(CLAUDE_TRIGGER_SECRET_PREFIX, {
				message: `Secret name must start with ${CLAUDE_TRIGGER_SECRET_PREFIX}`,
			})
			.optional(),
		/** `inbox` (default) skips Spam and Quarantine; `all` includes them. */
		mail: z.enum(["inbox", "all"]).optional(),
		/** Most runs one mailbox may start per hour. */
		maxPerHour: z.number().int().min(1).max(CLAUDE_TRIGGER_MAX_PER_HOUR_LIMIT).optional(),
	})
	.passthrough();

export type ClaudeTriggerSettings = z.infer<typeof ClaudeTriggerSettings>;
