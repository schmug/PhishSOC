// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

/** Pings to an outside monitor (Healthchecks.io), which alerts on a failure or a late ping. */

const PING_TRIES = 3;
const PING_TIMEOUT_MS = 10_000;

/**
 * Tell the monitor that a check passed, or why it failed. Does nothing without
 * a URL. Never throws: a ping that doesn't get through is late, and the monitor
 * alerts on that. `name` starts each log line.
 */
export async function pingMonitor(url: string | undefined, name: string, problem?: string): Promise<void> {
	const base = url?.trim().replace(/\/+$/, "");
	if (!base) return;
	for (let i = 1; i <= PING_TRIES; i++) {
		try {
			const res = await fetch(problem ? `${base}/fail` : base, {
				method: "POST",
				body: problem ?? "ok",
				signal: AbortSignal.timeout(PING_TIMEOUT_MS),
			});
			if (res.ok) return;
			console.error(`${name}: ping ${i} of ${PING_TRIES} returned ${res.status}`);
		} catch (e) {
			console.error(`${name}: ping ${i} of ${PING_TRIES} failed:`, (e as Error).message);
		}
	}
}
