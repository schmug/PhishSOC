// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { DEFAULT_FEEDS } from "../../workers/intel/defaults";
import { refreshAndCheckFeeds } from "../../workers/intel/feed-check";
import { clearDomainSettingsCache } from "../../workers/lib/domain-settings";
import { clearOrgSettingsCache } from "../../workers/lib/org-settings";
import type { Env } from "../../workers/types";

const MAILBOX = "mailboxes/user@example.com.json";
const PING = "https://ping.example/abc";
const FEED_URL = "https://feeds.example/private-token/list.txt";
const LIST = "https://evil.example/login\n";
const PASSED = [[PING, "ok"]];

const hoursAgo = (h: number) => new Date(Date.now() - h * 3600_000).toISOString();

/** `feed` answers for the feed's host. The rest goes to the monitor. */
function setup(opts: {
	feed?: () => Response;
	lastFetched?: string;
	refreshHours?: number;
	settings?: object;
	vars?: Record<string, unknown>;
	readState?: () => Promise<never>;
}) {
	const pings: unknown[][] = [];
	vi.stubGlobal(
		"fetch",
		vi.fn(async (url: string, init: { body?: string }) => {
			if (new URL(url).hostname === "ping.example") {
				pings.push([url, init.body]);
				return new Response("OK");
			}
			return (opts.feed ?? (() => new Response(LIST)))();
		}),
	);
	const settings = opts.settings ?? {
		intel: { feeds: [{ id: "testfeed", url: FEED_URL, kind: "url", refresh_hours: opts.refreshHours ?? 1 }] },
	};
	const state = opts.lastFetched ? { last_fetched_at: opts.lastFetched, etag: null, entry_count: 1 } : null;
	const stub = {
		getIntelFeedState: opts.readState ?? (async () => state),
		upsertIntelFeedState: async () => {},
	};
	const env = {
		FEED_CHECK_PING_URL: PING,
		BLOOM_KV: { get: async () => null, getWithMetadata: async () => ({ value: null, metadata: null }), put: async () => {} },
		BUCKET: {
			list: async () => ({ objects: [{ key: MAILBOX }] }),
			get: async (key: string) => (key === MAILBOX ? { etag: "e", json: async () => settings } : null),
		},
		MAILBOX: { idFromName: (n: string) => n, get: () => stub },
		...opts.vars,
	} as unknown as Env;
	return { env, pings };
}

const gone = () => new Response("", { status: 410 });

describe("feed check", () => {
	beforeEach(() => {
		clearOrgSettingsCache();
		clearDomainSettingsCache();
		vi.spyOn(console, "error").mockImplementation(() => {});
		vi.spyOn(console, "warn").mockImplementation(() => {});
		vi.spyOn(console, "log").mockImplementation(() => {});
	});
	afterEach(() => {
		vi.unstubAllGlobals();
		vi.restoreAllMocks();
	});

	it("passes when the feed downloads, however old the last download was", async () => {
		const t = setup({ lastFetched: hoursAgo(100) });
		await refreshAndCheckFeeds(t.env);
		expect(t.pings).toEqual(PASSED);
	});

	it("passes when the feed isn't due yet", async () => {
		const t = setup({ feed: gone, lastFetched: hoursAgo(1), refreshHours: 12 });
		await refreshAndCheckFeeds(t.env);
		expect(t.pings).toEqual(PASSED);
	});

	it.each([
		[1, 5, false],
		[1, 6, true],
		[6, 11, false],
		[6, 12, true],
		[12, 23, false],
		[12, 24, true],
	])("a feed refreshed every %i h, failing for %i h: stopped = %s", async (refreshHours, age, stopped) => {
		const t = setup({ feed: gone, lastFetched: hoursAgo(age), refreshHours });
		await refreshAndCheckFeeds(t.env);
		expect(t.pings).toEqual(stopped ? [[`${PING}/fail`, `testfeed: last downloaded ${age} hours ago`]] : PASSED);
	});

	it("counts an empty list as stopped", async () => {
		const t = setup({ feed: () => new Response("; moved\n"), lastFetched: hoursAgo(7) });
		await refreshAndCheckFeeds(t.env);
		expect(t.pings).toEqual([[`${PING}/fail`, "testfeed: last downloaded 7 hours ago"]]);
	});

	it("reports a feed that never downloaded, without its address", async () => {
		const t = setup({ feed: gone });
		await refreshAndCheckFeeds(t.env);
		expect(t.pings).toEqual([[`${PING}/fail`, "testfeed: never downloaded"]]);
	});

	it("reports a missing key, and passes with every built-in feed working", async () => {
		const all = (init: object) =>
			setup({ settings: {}, feed: () => new Response(`${LIST}192.0.2.0/24\n`), vars: init });
		const without = all({});
		await refreshAndCheckFeeds(without.env);
		expect(without.pings).toEqual([[`${PING}/fail`, "urlhaus: the URLHAUS_AUTH_KEY secret is not set"]]);

		const withKey = all({ URLHAUS_AUTH_KEY: "k" });
		await refreshAndCheckFeeds(withKey.env);
		expect(withKey.pings).toEqual(PASSED);
	});

	it("sends nothing when the last download can't be read, so only a lasting problem alerts", async () => {
		const t = setup({ readState: async () => Promise.reject(new Error("reset")) });
		await refreshAndCheckFeeds(t.env);
		expect(t.pings).toEqual([]);
	});

	it("reports a refresh that can't run at all", async () => {
		const broken = setup({ vars: { BUCKET: { list: async () => Promise.reject(new Error("down")) } } });
		await refreshAndCheckFeeds(broken.env);
		expect(broken.pings).toEqual([[`${PING}/fail`, "the refresh failed"]]);

		const unbound = setup({ vars: { BLOOM_KV: undefined } });
		await refreshAndCheckFeeds(unbound.env);
		expect(unbound.pings).toEqual([[`${PING}/fail`, "BLOOM_KV is not configured"]]);
	});

	it("still refreshes, and pings nobody, without the secret", async () => {
		const t = setup({ vars: { FEED_CHECK_PING_URL: undefined } });
		await refreshAndCheckFeeds(t.env);
		expect(fetch).toHaveBeenCalledOnce();
		expect(t.pings).toEqual([]);
	});

	it("ships no feed that Spamhaus emptied", () => {
		expect(DEFAULT_FEEDS.map((f) => f.id)).not.toContain("spamhaus-edrop");
	});
});
