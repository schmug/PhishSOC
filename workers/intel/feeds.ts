// Copyright (c) 2026 Cloudflare, Inc.
// Licensed under the Apache 2.0 license found in the LICENSE file or at:
//     https://opensource.org/licenses/Apache-2.0

/**
 * Threat-intel feed refresh and lookup.
 *
 * Refresh flow (runs on cron, see workers/app.ts scheduled handler):
 *   1. Read mailbox list from R2.
 *   2. For each mailbox with `intel.feeds`, fetch each feed (If-None-Match).
 *   3. Parse entries (domain or URL, ignore `#` comments).
 *   4. Build a bloom filter and store under KV key `intel:{feedId}:bloom`.
 *   5. Write the entries (deduplicated, capped at EXACT_KEY_CAP) as JSON
 *      arrays so we can confirm a bloom hit without false positives: one
 *      `intel:{feedId}:exact-blob`, or EXACT_SHARDS of them for a big feed.
 *      Never one key per entry.
 *   6. Update `intel_feed_state` row on the mailbox DO.
 *
 * Lookup flow:
 *   - `checkUrlAgainstFeeds(env, mailboxId, url)` — called by the security
 *     pipeline. Returns a `FeedMatch` (exact, derived or bloom-only tier; see
 *     `matchUrlAgainstFeeds`), `null` otherwise.
 *
 * Ingest and lookup compare canonical forms from `../lib/url-canonical`:
 * `normalizeHost` for domain-kind feeds, `canonicalFeedUrl` for url-kind.
 */

import type { Env } from "../types";
import { DEFAULT_FEEDS, FEED_KEY_PLACEHOLDER, type FeedDefinition } from "./defaults";
import {
	addToBloom,
	checkBloom,
	createBloom,
	deserializeBloom,
	fnv1a,
	serializeBloom,
} from "./bloom";
import { findCidrMatch, parseCidr, parseIpv4, type Ipv4Cidr } from "./cidr";
import { getMailboxStub, listMailboxes } from "../lib/email-helpers";
import { hostAllowed } from "../lib/host-allowlist";
import { resolveMailboxSettings } from "../lib/mailbox-settings";
import { getDomainSettings } from "../lib/domain-settings";
import { canonicalFeedUrl, normalizeHost } from "../lib/url-canonical";

/**
 * Most entries per feed that can confirm a match. Entries past it are in the
 * bloom only, so a link to one is a weak signal, never a confirmed hit.
 */
export const EXACT_KEY_CAP = 100_000;
/**
 * A feed with more entries than this is split over EXACT_SHARDS exact blobs.
 * A lookup loads one blob per link that hits the bloom, so its size bounds what
 * a message full of listed links can cost.
 */
export const EXACT_SHARD_THRESHOLD = 5000;
export const EXACT_SHARDS = 20;

/**
 * Limit for one feed download, body included. abuse.ch says a slow export can
 * take up to two hours, but feeds refresh one after another and a
 * cron run is stopped at 15 minutes, so keep the sum over the default feeds
 * below that.
 */
export const FEED_TIMEOUT_MS = 180_000;

/**
 * How early a feed may refresh. The cron runs hourly but a feed's time is saved
 * when its download ends, so the run one interval later always finds it a
 * little too fresh. Half a cron period lets that run through and no other.
 */
const REFRESH_SLACK_MS = 30 * 60 * 1000;

function bloomKey(feedId: string) {
	return `intel:${feedId}:bloom`;
}
/** Keys of a feed's exact blobs, each a JSON array of exact-match values. */
function exactKeys(feedId: string, shards = 1): string[] {
	const key = `intel:${feedId}:exact-blob`;
	return shards === 1 ? [key] : Array.from({ length: shards }, (_, i) => `${key}:${i}`);
}

/**
 * Which exact blob holds `value`. Url values go by origin + path, so the exact
 * link and every derived-tier entry for it are in the same blob.
 */
function exactShard(value: string, shards = 1): number {
	if (shards === 1) return 0;
	const end = value.search(/[?#]/);
	return fnv1a(end === -1 ? value : value.slice(0, end), 0) % shards;
}

/**
 * Ingest format of a domain/url feed's bloom + exact blob, stored as KV
 * metadata (`{ format }`) on each exact blob. Bump it whenever
 * `parseFeedBody` or `feedBloomKeys` output, or what the exact blobs hold,
 * changes: `refreshFeed` treats
 * blobs without the current format as not intact, so the next fetch is
 * unconditional and rebuilds them rather than a 304 renewing them forever.
 *   1 (implicit, no metadata): raw lines, values-only bloom.
 *   2: canonical values (`canonicalFeedUrl` / `normalizeHost`) + path keys.
 *   3: up to 100,000 exact values (was 2,000), split over blobs when large.
 */
export const FEED_BLOB_FORMAT = 3;

/** Request headers that can make a feed server answer 304 (lowercase). */
const VALIDATOR_HEADERS = new Set(["if-none-match", "if-modified-since"]);
/**
 * Storage key for `ip-cidr` feeds. Bloom filters don't fit CIDR membership
 * (an IP is checked against a *range*, not an exact string) so we materialise
 * the whole list as a JSON blob and linear-scan on lookup. DROP-class feeds
 * are a few thousand CIDRs — well under any KV size limit.
 */
function cidrKey(feedId: string) {
	return `intel:${feedId}:cidrs`;
}

export interface MailboxIntelSettings {
	feeds?: Array<{
		id: string;
		url?: string;
		kind?: "domain" | "url";
		refresh_hours?: number;
		headers?: Record<string, string>;
		/** If set, reads header value from a Worker secret of this name at refresh time. */
		auth_secret?: string;
	}>;
	hub?: {
		url: string;
		org_uuid: string;
		api_key_secret_name: string;
		auto_report: boolean;
		default_sharing_group_uuid?: string;
	};
}

/**
 * Load the resolved per-mailbox intel block (post-#106). The resolver
 * returns whichever tier supplied an `intel` value — mailbox if set, else
 * org, else empty — and `intel.feeds` / `intel.hub` are whole-replaced
 * (never deep-merged across tiers). Defaults from `DEFAULT_FEEDS` are
 * stitched in by `resolveFeeds` below.
 */
async function loadMailboxIntelSettings(
	env: Env,
	mailboxId: string,
): Promise<MailboxIntelSettings> {
	try {
		const resolved = await resolveMailboxSettings(env, mailboxId);
		return resolved.intel as MailboxIntelSettings;
	} catch {
		return {};
	}
}

/**
 * Load the domain-level intel block for the catch-all path, which has no
 * `mailboxId`. Returns whatever `intel` the domain settings carry (its `feeds`
 * array is the same shape as `MailboxIntelSettings.feeds`); `resolveFeeds`
 * stitches in `DEFAULT_FEEDS` when no domain-level overrides exist. Any read
 * failure degrades to `{}` so the lookup falls back to the default feeds.
 */
async function loadDomainIntelSettings(
	env: Env,
	domain: string,
): Promise<MailboxIntelSettings> {
	try {
		const resolved = await getDomainSettings(env, domain);
		return (resolved.intel ?? {}) as MailboxIntelSettings;
	} catch {
		return {};
	}
}

/**
 * Hostnames of the built-in default feeds. Always part of the
 * credential-destination allowlist below: a secret-bearing override of an
 * operator-trusted default feed keeps working with no extra config.
 */
const DEFAULT_FEED_HOSTS: string[] = DEFAULT_FEEDS.map((f) =>
	safeHostname(f.url),
).filter((h): h is string => h !== null);

function resolveFeeds(
	env: Env,
	settings: MailboxIntelSettings,
): FeedDefinition[] {
	const defaults =
		settings.feeds && settings.feeds.length > 0 ? [] : DEFAULT_FEEDS;
	const byId = new Map<string, FeedDefinition>(
		DEFAULT_FEEDS.map((f) => [f.id, f]),
	);
	const user: FeedDefinition[] = [];
	for (const f of settings.feeds ?? []) {
		const base = byId.get(f.id);
		const url = f.url ?? base?.url ?? "";
		const headers: Record<string, string> = { ...(f.headers ?? {}) };
		// Prevent confused deputy / secret exfiltration via unconstrained secret access.
		// Two conditions, both required (GHSA-jfj6-w954-96vg f27):
		//   1. Only explicitly designated feed secrets (`FEED_SECRET_` prefix)
		//      may be referenced from settings.
		//   2. The destination host must be pinned: the feed URL is
		//      teammate-editable, so the secret is only attached when the URL
		//      is https AND its hostname is on the operator-set
		//      `FEED_ALLOWED_HOSTS` env allowlist (or is a built-in
		//      DEFAULT_FEEDS host). Off-allowlist feeds still fetch — public
		//      no-secret feeds are never blocked — they just never carry the
		//      credential.
		if (
			f.auth_secret &&
			f.auth_secret.startsWith("FEED_SECRET_") &&
			hostAllowed(url, env.FEED_ALLOWED_HOSTS, DEFAULT_FEED_HOSTS)
		) {
			const secretValue = (env as unknown as Record<string, string>)[
				f.auth_secret
			];
			if (secretValue) headers["Authorization"] = secretValue;
		}
		user.push({
			id: f.id,
			url,
			kind: f.kind ?? base?.kind ?? "url",
			refreshHours: f.refresh_hours ?? base?.refreshHours ?? 6,
			description: base?.description ?? "User-configured feed",
			headers: Object.keys(headers).length > 0 ? headers : undefined,
			// The key only ever goes to the built-in URL, never to one from settings.
			urlKeySecret: base && url === base.url ? base.urlKeySecret : undefined,
			maxBytes: base && url === base.url ? base.maxBytes : undefined,
		});
	}
	// NOTE: We deliberately do NOT filter out feeds with an empty `url` here.
	// Default-feed entries may ship with `url: ""` as placeholders for
	// operator-configured endpoints (e.g. `crowdsec-community`, whose
	// download URL is account-specific and not public). Such feeds:
	//   - skip refresh in `refreshAllFeeds` via the explicit URL guard;
	//   - still participate in lookup via `checkIpAgainstFeeds` /
	//     `checkUrlAgainstFeeds` once their data has been materialised in
	//     KV (either by an operator-configured override URL or out-of-band).
	// Filtering them here would silently drop already-refreshed lookup data.
	return [...defaults, ...user];
}

export function parseFeedBody(body: string, kind: "domain" | "url"): string[] {
	const lines = body.split(/\r?\n/);
	const out: string[] = [];
	for (const raw of lines) {
		const line = raw.trim();
		if (!line || line.startsWith("#")) continue;
		if (kind === "domain") {
			const host = normalizeDomain(line);
			if (host) out.push(host);
		} else {
			// `url` feeds (URLhaus, OpenPhish) list specific malicious URLs.
			// Do NOT also derive the bare host: that would collapse e.g.
			// `https://github.com/evil/x` to `github.com` and later flag every
			// legitimate github.com link as a confirmed hit → hard_block. Match
			// the full URL only; host-level blocking is the job of `domain` feeds.
			// Stored in lossless canonical form; lookup canonicalizes the link
			// the same way. Non-http(s) and unparseable lines are skipped.
			const url = canonicalFeedUrl(line);
			if (url) out.push(url);
		}
	}
	return out;
}

/**
 * Namespace for derived-tier prefilter keys in url-feed blooms. The NUL
 * prefix never occurs in a URL, so a prefilter key can neither confirm nor
 * register as a bloom-only hit for a real link candidate.
 */
const PATH_KEY_PREFIX = "\u0000path:";

/** Derived-tier prefilter key for a canonical origin + path. */
function pathKey(base: string): string {
	return `${PATH_KEY_PREFIX}${base}`;
}

/**
 * Strings to add to a feed's bloom: every value, plus for url feeds one
 * `pathKey(origin + path)` per distinct path. A lookup probes the link's path
 * key to decide whether the exact blob can hold a derived match, whatever
 * the order or count of the entry's and link's query params. The exact blob
 * holds values only.
 */
export function feedBloomKeys(values: string[], kind: "domain" | "url"): string[] {
	if (kind !== "url") return values;
	const paths = new Set<string>();
	for (const v of values) {
		try {
			const u = new URL(v);
			paths.add(pathKey(`${u.origin}${u.pathname}`));
		} catch {
			// Unparseable values still go in the bloom; they just get no path key.
		}
	}
	return [...values, ...paths];
}

/**
 * Parse a CIDR-per-line body (e.g. Spamhaus DROP).
 *
 * Format expected:
 *   - One CIDR (or bare IP) per line.
 *   - Comment lines start with `;` (Spamhaus convention) or `#`.
 *   - Each entry can have a trailing reference suffix separated by `;`,
 *     e.g. `1.10.16.0/20 ; SBL233763` — strip everything from `;` onwards
 *     and parse the leading token.
 *   - Blank lines are skipped.
 *
 * A malformed entry is logged and skipped — a single bad line shouldn't
 * poison the whole feed refresh.
 */
export function parseCidrFeedBody(body: string, feedId: string): Ipv4Cidr[] {
	const lines = body.split(/\r?\n/);
	const out: Ipv4Cidr[] = [];
	for (const raw of lines) {
		const trimmed = raw.trim();
		if (!trimmed) continue;
		// Spamhaus uses `;` for comments; tolerate `#` too for foreign feeds.
		if (trimmed.startsWith(";") || trimmed.startsWith("#")) continue;
		// Strip trailing reference suffix. Each entry typically looks like
		// `1.10.16.0/20 ; SBL233763`; `;` and anything after is metadata.
		const semi = trimmed.indexOf(";");
		const head = (semi === -1 ? trimmed : trimmed.slice(0, semi)).trim();
		if (!head) continue;
		const cidr = parseCidr(head);
		if (!cidr) {
			console.warn(
				`feed ${feedId}: skipping malformed CIDR entry ${JSON.stringify(head)}`,
			);
			continue;
		}
		out.push(cidr);
	}
	return out;
}

/** Host of a domain-feed line (bare host, or a URL whose host is taken). */
function normalizeDomain(s: string): string | null {
	return normalizeHost(
		s
			.toLowerCase()
			.replace(/^https?:\/\//, "")
			.split(/[/?#]/)[0],
	);
}

/** Canonical host of a URL (see `normalizeHost`), or null when it has none. */
function safeHostname(url: string): string | null {
	try {
		return normalizeHost(new URL(url).hostname);
	} catch {
		return null;
	}
}

export interface RefreshResult {
	feeds: number;
	entries: number;
	/** One line for each feed that has had no new download for too long. */
	stopped: string[];
	/** Ids of feeds whose last download couldn't be read. */
	unknown: string[];
}

/**
 * How long a feed may go without a download before it counts as stopped. Every
 * feed gets several failed tries first, and still has stored data at this point:
 * `refreshFeed` keeps it for four refreshes, and at least a day.
 */
function stoppedAfterMs(feed: FeedDefinition): number {
	return Math.max(6, feed.refreshHours * 2) * 3600 * 1000 - REFRESH_SLACK_MS;
}

/** Why a feed counts as stopped, or null. Never quotes the URL, which can hold a key. */
function stoppedReason(feed: FeedDefinition, lastFetchedAt: string | null | undefined): string | null {
	if (!lastFetchedAt) return `${feed.id}: never downloaded`;
	const ageMs = Date.now() - Date.parse(lastFetchedAt);
	if (ageMs < stoppedAfterMs(feed)) return null;
	return `${feed.id}: last downloaded ${Math.round(ageMs / 3600_000)} hours ago`;
}

/** Refresh all feeds across all mailboxes. Called from the cron handler. */
export async function refreshAllFeeds(env: Env): Promise<RefreshResult> {
	if (!env.BLOOM_KV) {
		console.warn(
			"BLOOM_KV binding not configured — skipping intel feed refresh",
		);
		return { feeds: 0, entries: 0, stopped: ["BLOOM_KV is not configured"], unknown: [] };
	}
	const mailboxes = await listMailboxes(env.BUCKET);
	const handled = new Set<string>();
	let feeds = 0;
	let entries = 0;
	const stopped: string[] = [];
	const unknown: string[] = [];
	for (const { id: mailboxId } of mailboxes) {
		const settings = await loadMailboxIntelSettings(env, mailboxId);
		const resolved = resolveFeeds(env, settings);
		for (const feed of resolved) {
			if (handled.has(feed.id)) continue; // global, not per-mailbox, to avoid duplicate work
			handled.add(feed.id);
			// Placeholder defaults (e.g. `crowdsec-community`) carry an
			// empty URL until an operator overrides it. Skip silently —
			// the lookup path still consults KV for any data that's been
			// materialised out-of-band.
			if (!feed.url) continue;
			if (feed.urlKeySecret && !feedUrlKey(env, feed)) {
				console.warn(
					`feed ${feed.id} is not refreshing: set the ${feed.urlKeySecret} Worker secret`,
				);
				stopped.push(`${feed.id}: the ${feed.urlKeySecret} secret is not set`);
				continue;
			}
			let state: FeedState;
			try {
				state = await getMailboxStub(env, mailboxId).getIntelFeedState(feed.id);
			} catch (e) {
				console.error(`feed refresh ${feed.id} failed:`, (e as Error).message);
				unknown.push(feed.id);
				continue;
			}
			try {
				// Honor refreshHours: skip if the feed was fetched more recently than
				// its configured interval. A null/absent last_fetched_at is treated as
				// a first run and always triggers a fetch.
				if (state?.last_fetched_at) {
					const elapsedMs = Date.now() - Date.parse(state.last_fetched_at);
					if (elapsedMs < feed.refreshHours * 3600 * 1000 - REFRESH_SLACK_MS) continue;
				}
				const refreshed = await refreshFeed(env, mailboxId, feed, state);
				feeds++;
				entries += refreshed.entries;
				// An empty list isn't stored and doesn't count as a download.
				if (refreshed.entries > 0) continue;
			} catch (e) {
				console.error(`feed refresh ${feed.id} failed:`, (e as Error).message);
			}
			const reason = stoppedReason(feed, state?.last_fetched_at);
			if (reason) stopped.push(reason);
		}
	}
	return { feeds, entries, stopped, unknown };
}

/** The key a feed carries in its URL path, or undefined when none is set. */
function feedUrlKey(env: Env, feed: FeedDefinition): string | undefined {
	return feed.urlKeySecret && env[feed.urlKeySecret]?.trim();
}

/**
 * Fetch a feed, putting its key in the URL for this request only. A fetch
 * error can quote the URL it failed on, so the key is taken out of it before
 * the caller logs it.
 */
async function fetchFeed(
	env: Env,
	feed: FeedDefinition,
	headers: Record<string, string>,
): Promise<Response> {
	const init = { headers, signal: AbortSignal.timeout(FEED_TIMEOUT_MS) };
	const key = feedUrlKey(env, feed);
	if (!key) return fetch(feed.url, init);
	const encoded = encodeURIComponent(key);
	try {
		return await fetch(feed.url.replace(FEED_KEY_PLACEHOLDER, () => encoded), init);
	} catch (e) {
		throw new Error((e as Error).message.replaceAll(encoded, FEED_KEY_PLACEHOLDER));
	}
}

/**
 * Read a feed's body. A failure says how much had arrived, which tells a slow
 * download from a server that sent nothing. It names the error only by type,
 * because the message can quote the URL and its key. A list longer than
 * `feed.maxBytes` is cut at the last whole line.
 */
async function readFeedBody(res: Response, feed: FeedDefinition): Promise<string> {
	if (!res.body) return "";
	const reader = res.body.getReader();
	const decoder = new TextDecoder();
	let text = "";
	let bytes = 0;
	try {
		for (;;) {
			const { done, value } = await reader.read();
			if (done) return text + decoder.decode();
			bytes += value.byteLength;
			text += decoder.decode(value, { stream: true });
			if (feed.maxBytes && bytes >= feed.maxBytes) {
				console.warn(`feed ${feed.id}: list is over ${feed.maxBytes} bytes, using the first part`);
				// Not awaited: the server may take a while to notice.
				reader.cancel().catch(() => {});
				return text.slice(0, text.lastIndexOf("\n") + 1);
			}
		}
	} catch (e) {
		throw new Error(`${feed.url} stopped after ${bytes} bytes (${(e as Error).name})`);
	}
}

type FeedState = Awaited<
	ReturnType<ReturnType<typeof getMailboxStub>["getIntelFeedState"]>
>;

async function refreshFeed(
	env: Env,
	mailboxId: string,
	feed: FeedDefinition,
	state: FeedState,
): Promise<{ entries: number }> {
	const stub = getMailboxStub(env, mailboxId);

	// Read the blobs this feed's lookups depend on BEFORE fetching. A 304
	// carries no body, so the only way to renew their TTL (KV has no touch
	// operation) is to rewrite the values just read — and if any blob has
	// already TTL-expired, only an unconditional 200 can rebuild it.
	const existingBlobs: Array<{
		key: string;
		value: ArrayBuffer | string;
		metadata?: { format: number };
	}> = [];
	// Intact = every required blob is alive AND carries the current ingest
	// format. A 304 only renews what is stored, so blobs from an older build
	// would otherwise be renewed forever and never pick up the new format.
	let blobsIntact = false;
	if (feed.kind === "ip-cidr") {
		const value = await env.BLOOM_KV.get(cidrKey(feed.id), "text");
		if (value !== null) {
			existingBlobs.push({ key: cidrKey(feed.id), value });
			blobsIntact = true;
		}
	} else {
		const value = await env.BLOOM_KV.get(bloomKey(feed.id), "arrayBuffer");
		const filter = value && deserializeBloom(value);
		if (filter) {
			existingBlobs.push({ key: bloomKey(feed.id), value });
			blobsIntact = true;
			for (const key of exactKeys(feed.id, filter.shards)) {
				const exact = await env.BLOOM_KV.getWithMetadata<{ format?: number }>(key, "text");
				if (exact.value === null || exact.metadata?.format !== FEED_BLOB_FORMAT) {
					blobsIntact = false;
					break;
				}
				existingBlobs.push({ key, value: exact.value, metadata: { format: FEED_BLOB_FORMAT } });
			}
		}
	}

	const headers: Record<string, string> = { ...(feed.headers ?? {}) };
	// Conditional GET only while every required blob is still alive in KV — a
	// 304 is only safe to trust if the data it vouches for hasn't expired.
	if (blobsIntact) {
		if (state?.etag) headers["If-None-Match"] = state.etag;
	} else {
		// Only a 200 can rebuild missing or old-format blobs: drop any
		// operator-configured validator (`intel.feeds[].headers`, any case)
		// that could draw a 304 and fail every retry.
		for (const name of Object.keys(headers)) {
			if (VALIDATOR_HEADERS.has(name.toLowerCase())) delete headers[name];
		}
	}

	const res = await fetchFeed(env, feed, headers);
	const ttlSeconds = Math.max(feed.refreshHours * 3600 * 4, 86400);
	if (res.status === 304) {
		if (!blobsIntact) {
			// We didn't send If-None-Match, so this 304 violates the protocol —
			// and with blobs missing there is no body to rebuild from. Fail the
			// refresh; last_fetched_at stays stale so the next cron run retries.
			throw new Error(`${feed.url} returned 304 to an unconditional request`);
		}
		// Renew the TTLs by rewriting the just-read values, and record the
		// refresh so the refreshHours gate keeps renewal at O(feeds) writes per
		// interval rather than per cron run.
		// Intact implies the current format, so the exact blob's metadata is
		// rewritten as-is (a put without metadata would drop it).
		for (const { key, value, metadata } of existingBlobs) {
			await env.BLOOM_KV.put(key, value, {
				expirationTtl: ttlSeconds,
				...(metadata ? { metadata } : {}),
			});
		}
		await stub.upsertIntelFeedState(feed.id, {
			url: feed.url,
			last_fetched_at: new Date().toISOString(),
			etag: state?.etag ?? null,
			entry_count: state?.entry_count ?? 0,
			bloom_kv_key:
				feed.kind === "ip-cidr" ? cidrKey(feed.id) : bloomKey(feed.id),
		});
		return { entries: state?.entry_count ?? 0 };
	}
	if (!res.ok) throw new Error(`${feed.url} returned ${res.status}`);

	const body = await readFeedBody(res, feed);

	if (feed.kind === "ip-cidr") {
		// CIDR feeds use a separate storage path: a JSON blob of
		// `{ network, mask, prefix }` rows, scanned linearly on lookup. Bloom
		// filters answer "is this exact string in the set" — they can't answer
		// "is this IP inside any of these ranges". DROP-class feeds are a few
		// thousand entries (well under any KV size limit) so JSON is fine.
		const cidrs = parseCidrFeedBody(body, feed.id);
		if (cidrs.length === 0) return { entries: 0 };
		const serialized = JSON.stringify(
			cidrs.map((c) => ({ n: c.network, m: c.mask, p: c.prefix })),
		);
		await env.BLOOM_KV.put(cidrKey(feed.id), serialized, {
			expirationTtl: ttlSeconds,
		});
		await stub.upsertIntelFeedState(feed.id, {
			url: feed.url,
			last_fetched_at: new Date().toISOString(),
			etag: res.headers.get("ETag") ?? null,
			entry_count: cidrs.length,
			bloom_kv_key: cidrKey(feed.id),
		});
		return { entries: cidrs.length };
	}

	const values = parseFeedBody(body, feed.kind);
	if (values.length === 0) return { entries: 0 };

	const bloomKeys = feedBloomKeys(values, feed.kind);
	const bloom = createBloom(bloomKeys.length);
	for (const v of bloomKeys) addToBloom(bloom, v);

	// Write a bounded subset of exact-match values, split over a fixed number of
	// blobs when there are many: at most EXACT_SHARDS + 1 KV writes per refresh,
	// never one per entry. Deduped first, so duplicates don't waste the cap.
	const exactSlice = [...new Set(values)].slice(0, EXACT_KEY_CAP);
	if (exactSlice.length > EXACT_SHARD_THRESHOLD) bloom.shards = EXACT_SHARDS;
	const keys = exactKeys(feed.id, bloom.shards);
	const blobs: string[][] = keys.map(() => []);
	for (const v of exactSlice) blobs[exactShard(v, bloom.shards)].push(v);
	for (const [i, key] of keys.entries()) {
		await env.BLOOM_KV.put(key, JSON.stringify(blobs[i]), {
			expirationTtl: ttlSeconds,
			metadata: { format: FEED_BLOB_FORMAT },
		});
	}
	// The bloom goes last: it says how many exact blobs there are, so they must
	// exist by the time a lookup reads it.
	await env.BLOOM_KV.put(bloomKey(feed.id), serializeBloom(bloom), {
		// Bounded TTL — a dead cron should eventually stop consulting stale data.
		expirationTtl: ttlSeconds,
	});

	await stub.upsertIntelFeedState(feed.id, {
		url: feed.url,
		last_fetched_at: new Date().toISOString(),
		etag: res.headers.get("ETag") ?? null,
		entry_count: values.length,
		bloom_kv_key: bloomKey(feed.id),
	});

	return { entries: values.length };
}

export interface FeedMatch {
	matched: true;
	feedId: string;
	/** The feed entry that matched (the raw link for a bloom-only hit). */
	value: string;
	/** Exact tier: the exact blob holds the canonical (or raw) link. Drives hard_block. */
	confirmed: boolean;
	/**
	 * Derived tier: the link equals `value` only after one lossy step
	 * (`derivation`). Always `confirmed: false`, so triage never
	 * short-circuits on it; confirmed against the exact blob, never bloom-only.
	 */
	derived?: true;
	derivation?: Derivation;
	/** On a derived result: every distinct feed with a derived hit for this link. */
	derivedFeedIds?: string[];
}

/**
 * Lossy steps that turn a link into a derived-tier candidate:
 *   - `fragment`: the link's non-empty fragment is removed.
 *   - `query-superset`: the entry's query params are a sub-multiset of the
 *     link's (an entry with no query matches any link query); the link's
 *     fragment may also be removed.
 */
export type Derivation = "fragment" | "query-superset";

/**
 * Check a URL against all configured feeds: the canonical host for `domain`
 * feeds, the canonical full URL for `url` feeds. Returns the best match by
 * tier (exact > derived > bloom-only); see `matchUrlAgainstFeeds`.
 *
 * `url` feeds are matched on the full URL only — never on the apex host — so a
 * URLhaus/OpenPhish entry hosted on a shared host (github.com, drive.google.com,
 * …) cannot collateral-block every legitimate link to that host.
 */
export async function checkUrlAgainstFeeds(
	env: Env,
	mailboxId: string,
	fullUrl: string,
): Promise<FeedMatch | null> {
	if (!env.BLOOM_KV) return null;
	const host = safeHostname(fullUrl);
	if (!host) return null;
	const settings = await loadMailboxIntelSettings(env, mailboxId);
	return matchUrlAgainstFeeds(env, resolveFeeds(env, settings), fullUrl, host);
}

/**
 * Batch variant of `checkUrlAgainstFeeds` for callers that check several URLs
 * for one mailbox (the outbound send-risk classifier): resolves the mailbox's
 * feed list once instead of once per URL. Returns one entry per input URL, in
 * order — `null` for no match or an unparseable URL.
 */
export async function checkUrlsAgainstFeeds(
	env: Env,
	mailboxId: string,
	fullUrls: string[],
): Promise<Array<FeedMatch | null>> {
	if (!env.BLOOM_KV || fullUrls.length === 0) return fullUrls.map(() => null);
	const feeds = resolveFeeds(env, await loadMailboxIntelSettings(env, mailboxId));
	const out: Array<FeedMatch | null> = [];
	for (const fullUrl of fullUrls) {
		const host = safeHostname(fullUrl);
		out.push(host ? await matchUrlAgainstFeeds(env, feeds, fullUrl, host) : null);
	}
	return out;
}

/**
 * Domain-scoped variant of `checkUrlAgainstFeeds` for the catch-all path,
 * which has no `mailboxId`. Resolves feeds from the domain's intel settings
 * (a domain-level `intel.feeds` override, else `DEFAULT_FEEDS` via
 * `resolveFeeds`) and matches the URL the same way. Returns `null` when
 * `BLOOM_KV` is unconfigured or the URL has no parseable host — never throws.
 */
export async function checkUrlAgainstFeedsForDomain(
	env: Env,
	domain: string,
	fullUrl: string,
): Promise<FeedMatch | null> {
	if (!env.BLOOM_KV) return null;
	const host = safeHostname(fullUrl);
	if (!host) return null;
	const settings = await loadDomainIntelSettings(env, domain);
	return matchUrlAgainstFeeds(env, resolveFeeds(env, settings), fullUrl, host);
}

/**
 * Link query tokens above which the derived-tier bloom probes are skipped and
 * the exact blob is scanned directly. Bounds per-link hashing; on a bloom
 * without path keys, padding a link with extra params cannot push a listed
 * param past the single-param probes.
 */
const DERIVED_PROBE_TOKEN_CAP = 32;

/** A canonical link split for derived-tier matching. */
interface LinkParts {
	/** Origin + path (`https://host/path`). */
	base: string;
	/** Query without the `?`; "" when none. */
	query: string;
	/** `query` split on `&`, empty tokens dropped. */
	tokens: string[];
	/** Fragment with the `#`; "" when none. */
	hash: string;
}

function linkParts(canonical: string): LinkParts {
	const u = new URL(canonical);
	const query = u.search.slice(1);
	return {
		base: `${u.origin}${u.pathname}`,
		query,
		tokens: query.split("&").filter(Boolean),
		hash: u.hash,
	};
}

/**
 * Bloom prefilter strings for the derived tier. A bloom hit only triggers
 * the exact-blob scan in `findDerived`; it never counts as a match on its
 * own. Empty when the link has no query and no fragment: nothing lossy to
 * remove.
 *   - `pathKey(base)`: written by `feedBloomKeys` for every url entry, so it
 *     covers entries with any number of params.
 *   - Fallback for blooms written before path keys existed: the link without
 *     its fragment, and the link (with and without its fragment) carrying no
 *     query or a single one of its query params.
 */
function derivedProbes(p: LinkParts): string[] {
	if (!p.query && !p.hash) return [];
	const out = new Set<string>([pathKey(p.base)]);
	for (const hash of p.hash ? [p.hash, ""] : [""]) {
		if (hash !== p.hash) out.add(`${p.base}${p.query ? `?${p.query}` : ""}${hash}`);
		if (p.tokens.length === 0) continue;
		out.add(`${p.base}${hash}`);
		for (const token of p.tokens) out.add(`${p.base}?${token}${hash}`);
	}
	return [...out];
}

/**
 * Scan an exact blob for an entry the link equals after one lossy step.
 * Entries are canonical (`canonicalFeedUrl`), so entry and link share `base`
 * byte for byte. An entry's fragment must equal the link's: removing a
 * fragment from the ENTRY would widen it to every fragment of that page.
 */
function findDerived(
	exactSet: Set<string>,
	p: LinkParts,
): { entry: string; derivation: Derivation } | null {
	const linkCounts = new Map<string, number>();
	for (const t of p.tokens) linkCounts.set(t, (linkCounts.get(t) ?? 0) + 1);
	for (const entry of exactSet) {
		if (!entry.startsWith(p.base)) continue;
		const rest = entry.slice(p.base.length);
		if (rest !== "" && rest[0] !== "?" && rest[0] !== "#") continue;
		const hashAt = rest.indexOf("#");
		const entryHash = hashAt === -1 ? "" : rest.slice(hashAt);
		if (entryHash !== "" && entryHash !== p.hash) continue;
		const entryQuery = (hashAt === -1 ? rest : rest.slice(0, hashAt)).replace(/^\?/, "");
		if (entryQuery === p.query) {
			// Same query and same fragment is the exact tier, not derived.
			if (entryHash === p.hash) continue;
			return { entry, derivation: "fragment" };
		}
		const entryCounts = new Map<string, number>();
		for (const t of entryQuery.split("&").filter(Boolean)) {
			entryCounts.set(t, (entryCounts.get(t) ?? 0) + 1);
		}
		let subset = true;
		for (const [t, n] of entryCounts) {
			if ((linkCounts.get(t) ?? 0) < n) {
				subset = false;
				break;
			}
		}
		if (subset) return { entry, derivation: "query-superset" };
	}
	return null;
}

/**
 * Shared matching loop for `url`/`domain` feeds. Scans every feed and returns
 * the best tier, independent of feed order:
 *   1. Exact (`confirmed: true`): the exact blob holds the candidate. Domain
 *      feeds: the canonical host. Url feeds: the lossless canonical link, then
 *      the raw link, so blobs written before canonical ingest (TTL
 *      `max(4 × refreshHours, 24h)`) keep confirming. Returned immediately.
 *   2. Derived (`derived: true`, url feeds only): see `findDerived`. One per
 *      feed; `derivedFeedIds` lists every feed with one.
 *   3. Bloom-only (`confirmed: false`): an exact candidate the bloom holds
 *      but the exact blob does not (false positive or past `EXACT_KEY_CAP`).
 * CIDR feeds are skipped — they are matched by `checkIpAgainstFeeds`.
 * Assumes `env.BLOOM_KV` is present (callers guard).
 */
async function matchUrlAgainstFeeds(
	env: Env,
	feeds: FeedDefinition[],
	fullUrl: string,
	host: string,
): Promise<FeedMatch | null> {
	const canonical = canonicalFeedUrl(fullUrl);
	const urlCandidates = [...new Set([canonical ?? fullUrl, fullUrl])];
	const parts = canonical ? linkParts(canonical) : null;
	const probes = parts && parts.tokens.length <= DERIVED_PROBE_TOKEN_CAP ? derivedProbes(parts) : null;
	let bloomOnly: FeedMatch | null = null;
	let derived: FeedMatch | null = null;
	const derivedFeedIds = new Set<string>();

	for (const feed of feeds) {
		// URL/domain-feed lookup only — CIDR feeds use `checkIpAgainstFeeds`.
		// Mixing them would bloom-test a URL string against IP ranges and
		// emit nonsense.
		if (feed.kind !== "domain" && feed.kind !== "url") continue;
		const serialized = await env.BLOOM_KV.get(bloomKey(feed.id), "arrayBuffer");
		if (!serialized) continue;
		const filter = deserializeBloom(serialized);
		if (!filter) continue;
		// `domain` feeds match the exact canonical host (never a parent
		// domain); `url` feeds match the full URL only. parseFeedBody no
		// longer stores apex hosts for url feeds, so matching `host` here
		// would never confirm and would only risk a shared-host false
		// positive (e.g. github.com).
		const candidates = feed.kind === "domain" ? [host] : urlCandidates;
		// An exact blob is up to ~500 KB and this runs per URL on the security
		// pipeline's hot path — fetch it lazily on the first bloom hit, at
		// most once per feed. One blob covers every candidate below: they share
		// their origin + path.
		const exactKey = exactKeys(feed.id, filter.shards)[exactShard(candidates[0], filter.shards)];
		let exactSet: Set<string> | null | undefined;
		for (const v of candidates) {
			if (!checkBloom(filter, v)) continue;
			if (exactSet === undefined) exactSet = await loadExactSet(env, exactKey);
			// No exact blob (missing or unparseable) → degrade to a bloom-only
			// hit (`confirmed: false`) rather than throwing out of the lookup.
			if (exactSet?.has(v))
				return { matched: true, feedId: feed.id, value: v, confirmed: true };
			if (!bloomOnly)
				bloomOnly = {
					matched: true,
					feedId: feed.id,
					value: v,
					confirmed: false,
				};
		}

		// Derived tier. Only the exact blob can confirm it: a probe's bloom
		// hit merely decides whether the blob is worth loading.
		if (feed.kind !== "url" || !parts || derivedFeedIds.has(feed.id)) continue;
		if (exactSet === undefined) {
			if (probes && !probes.some((p) => checkBloom(filter, p))) continue;
			exactSet = await loadExactSet(env, exactKey);
		}
		if (!exactSet) continue;
		const hit = findDerived(exactSet, parts);
		if (!hit) continue;
		// Shadow measurement of the derived tier's volume and false-positive
		// rate in Workers logs. The link itself is not logged.
		console.info(
			`intel derived match: feedId=${feed.id} entry=${hit.entry} derivation=${hit.derivation}`,
		);
		derivedFeedIds.add(feed.id);
		derived ??= {
			matched: true,
			feedId: feed.id,
			value: hit.entry,
			confirmed: false,
			derived: true,
			derivation: hit.derivation,
		};
	}
	if (derived) return { ...derived, derivedFeedIds: [...derivedFeedIds] };
	return bloomOnly;
}

/**
 * Load one of a feed's exact blobs. Returns null when the key is missing or
 * unparseable — a bloom hit then degrades to `confirmed: false` (bloom-only)
 * instead of failing the whole lookup.
 */
async function loadExactSet(
	env: Env,
	key: string,
): Promise<Set<string> | null> {
	const raw = await env.BLOOM_KV.get(key, "text");
	if (!raw) return null;
	try {
		const parsed: unknown = JSON.parse(raw);
		if (!Array.isArray(parsed)) return null;
		return new Set(parsed.filter((v): v is string => typeof v === "string"));
	} catch {
		return null;
	}
}

export interface IpFeedMatch {
	matched: true;
	feedId: string;
	feedDescription: string;
	ip: string;
	cidr: string;
}

interface SerializedCidrRow {
	n: number;
	m: number;
	p: number;
}

/**
 * Resolve and check an IPv4 address against every configured `ip-cidr` feed.
 * Returns the first matching feed (feeds are checked in `resolveFeeds` order:
 * defaults first, then user-configured) so callers don't double-score one IP.
 *
 * Membership is checked via masked IPv4-as-uint32 comparison — see
 * `workers/intel/cidr.ts`. The serialized list is fetched once per feed per
 * call; callers that loop over many IPs should memoise it themselves.
 */
export async function checkIpAgainstFeeds(
	env: Env,
	mailboxId: string,
	ip: string,
): Promise<IpFeedMatch | null> {
	if (!env.BLOOM_KV) return null;
	const ipNum = parseIpv4(ip);
	if (ipNum === null) return null;
	const settings = await loadMailboxIntelSettings(env, mailboxId);
	const feeds = resolveFeeds(env, settings).filter((f) => f.kind === "ip-cidr");
	for (const feed of feeds) {
		const serialized = await env.BLOOM_KV.get(cidrKey(feed.id), "text");
		if (!serialized) continue;
		let rows: SerializedCidrRow[];
		try {
			rows = JSON.parse(serialized) as SerializedCidrRow[];
		} catch {
			continue;
		}
		if (!Array.isArray(rows)) continue;
		const cidrs: Ipv4Cidr[] = rows.map((r) => ({
			network: r.n >>> 0,
			mask: r.m >>> 0,
			prefix: r.p,
		}));
		const match = findCidrMatch(ipNum, cidrs);
		if (match) {
			const cidrText = formatCidr(match);
			return {
				matched: true,
				feedId: feed.id,
				feedDescription: feed.description,
				ip,
				cidr: cidrText,
			};
		}
	}
	return null;
}

function formatCidr(c: Ipv4Cidr): string {
	const a = (c.network >>> 24) & 0xff;
	const b = (c.network >>> 16) & 0xff;
	const cc = (c.network >>> 8) & 0xff;
	const d = c.network & 0xff;
	return `${a}.${b}.${cc}.${d}/${c.prefix}`;
}

/**
 * Mailbox-agnostic variant of `checkIpAgainstFeeds` — checks only the
 * default `ip-cidr` feeds (Spamhaus DROP) against global `BLOOM_KV`.
 * Used by the catch-all analyzer which has no per-mailbox context.
 */
export async function checkIpAgainstDefaultFeeds(
	env: Env,
	ip: string,
): Promise<IpFeedMatch | null> {
	if (!env.BLOOM_KV) return null;
	const ipNum = parseIpv4(ip);
	if (ipNum === null) return null;
	const feeds = DEFAULT_FEEDS.filter((f) => f.kind === "ip-cidr");
	for (const feed of feeds) {
		const serialized = await env.BLOOM_KV.get(cidrKey(feed.id), "text");
		if (!serialized) continue;
		let rows: SerializedCidrRow[];
		try {
			rows = JSON.parse(serialized) as SerializedCidrRow[];
		} catch {
			continue;
		}
		if (!Array.isArray(rows)) continue;
		const cidrs: Ipv4Cidr[] = rows.map((r) => ({
			network: r.n >>> 0,
			mask: r.m >>> 0,
			prefix: r.p,
		}));
		const match = findCidrMatch(ipNum, cidrs);
		if (match)
			return {
				matched: true,
				feedId: feed.id,
				feedDescription: feed.description,
				ip,
				cidr: formatCidr(match),
			};
	}
	return null;
}
