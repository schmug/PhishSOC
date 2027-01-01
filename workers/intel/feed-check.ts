// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

/**
 * Hourly feed refresh, reported to an outside monitor. A feed that stops only
 * logs an error, and its stored data expires a day or two later, so nothing in
 * the app shows it. Setup is in docs/feed-check.md.
 */

import { pingMonitor } from "../lib/monitor-ping";
import type { Env } from "../types";
import { refreshAllFeeds } from "./feeds";

const NAME = "feed check";

/** Hourly cron. Never throws. */
export async function refreshAndCheckFeeds(env: Env): Promise<void> {
	let result: Awaited<ReturnType<typeof refreshAllFeeds>>;
	try {
		result = await refreshAllFeeds(env);
	} catch (e) {
		console.error("intel feed refresh failed:", (e as Error).message);
		await pingMonitor(env.FEED_CHECK_PING_URL, NAME, "the refresh failed");
		return;
	}
	const { feeds, entries, stopped, unknown } = result;
	console.log(`intel: refreshed ${feeds} feeds, ${entries} entries`);
	if (stopped.length > 0) {
		const problem = stopped.join("\n");
		console.error(`${NAME}: ${problem}`);
		await pingMonitor(env.FEED_CHECK_PING_URL, NAME, problem);
	} else if (unknown.length > 0) {
		// Neither a pass nor a failure. If it goes on, the ping is late and the monitor alerts.
		console.error(`${NAME}: could not read the state of ${unknown.join(", ")}`);
	} else {
		await pingMonitor(env.FEED_CHECK_PING_URL, NAME);
	}
}
