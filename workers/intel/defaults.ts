// Copyright (c) 2026 Cloudflare, Inc.
// Licensed under the Apache 2.0 license found in the LICENSE file or at:
//     https://opensource.org/licenses/Apache-2.0

/**
 * Default threat-intel feeds shipped with the project.
 *
 * Each feed is a newline-delimited list of domains or URLs. The refresh
 * worker tolerates comments (lines starting with `#`) and blank lines.
 *
 * Licensing notes for redistribution:
 * - URLhaus is public-domain (CC0) — safe to mirror.
 * - PhishTank requires an API key + attribution — ship as opt-in config only.
 * - PhishDestroy / DestroyList publish plain text feeds; check their current
 *   terms before redistributing aggregated copies from the hub.
 * Consumers are free to add their own feeds via mailbox settings.
 */

/**
 * Default score threshold at or above which a catch-all probe is submitted to
 * the community hub via the corroboration API (#437). Overridable per-domain
 * via `catchall_intel.hub_report_threshold`. A probe scoring below this is
 * considered too low-confidence to share.
 */
export const DEFAULT_CATCHALL_HUB_REPORT_THRESHOLD = 70;

/**
 * Default score threshold at or above which a catch-all probe is dispatched for
 * an async deep-scan (RDAP domain age + redirect-chain resolution) (#438).
 * Overridable per-domain via `catchall_intel.deep_scan_threshold`.
 */
export const DEFAULT_CATCHALL_DEEP_SCAN_THRESHOLD = 60;

export interface FeedDefinition {
	id: string;
	url: string;
	/**
	 * Content type of the feed:
	 *   - `domain` — registrable hostnames, one per line
	 *   - `url`    — full URLs, one per line
	 *   - `ip-cidr` — IPv4 CIDRs (or single IPs treated as `/32`), one per line.
	 *     Stored differently from `domain`/`url` feeds: bloom filters don't fit
	 *     CIDR membership, so the refresher writes the parsed CIDR list as a
	 *     single KV blob and lookup does a linear scan with IPv4-as-uint32
	 *     masking. See `workers/intel/feeds.ts` for details.
	 */
	kind: "domain" | "url" | "ip-cidr";
	refreshHours: number;
	/** One-line human description. */
	description: string;
	/**
	 * Optional per-feed extra request headers. Used for authenticated pulls
	 * (e.g. hub destroylist with `Authorization: <api-key>`).
	 */
	headers?: Record<string, string>;
	/**
	 * Worker secret whose value replaces `FEED_KEY_PLACEHOLDER` in `url`, for
	 * providers that only take a key in the URL path. Built-in feeds only: it
	 * is never read from settings, which teammates can edit. `url` keeps the
	 * placeholder everywhere except the outgoing request, so the key stays out
	 * of logs and stored feed state. Unset secret → the feed isn't refreshed.
	 */
	urlKeySecret?: "URLHAUS_AUTH_KEY";
	/**
	 * Stop reading the list after about this many bytes and use what arrived.
	 * For a list whose size the provider doesn't bound: a Worker has 128 MB of
	 * memory. Built-in feeds only.
	 */
	maxBytes?: number;
}

/** Stands for the `urlKeySecret` value in a `FeedDefinition.url`. */
export const FEED_KEY_PLACEHOLDER = "{auth-key}";

export const DEFAULT_FEEDS: FeedDefinition[] = [
	{
		id: "urlhaus",
		// The keyless `urlhaus.abuse.ch/downloads/` exports now answer 410.
		// Exports need a free abuse.ch Auth-Key in the URL path:
		// https://urlhaus.abuse.ch/api/#auth_key
		// `urls_recent.txt` is the last 30 days. `urls_online.txt` is too big: at
		// 27 MB and 3 minutes it was still downloading (2026-12-30).
		url: `https://urlhaus-api.abuse.ch/v2/files/exports/${FEED_KEY_PLACEHOLDER}/urls_recent.txt`,
		urlKeySecret: "URLHAUS_AUTH_KEY",
		maxBytes: 8 * 1024 * 1024,
		kind: "url",
		refreshHours: 1,
		description: "abuse.ch URLhaus — malicious URLs added in the last 30 days (CC0).",
	},
	{
		id: "openphish",
		url: "https://openphish.com/feed.txt",
		kind: "url",
		refreshHours: 6,
		description: "OpenPhish community phishing URL feed.",
	},
	{
		id: "spamhaus-drop",
		url: "https://www.spamhaus.org/drop/drop.txt",
		kind: "ip-cidr",
		refreshHours: 12,
		description:
			"Spamhaus DROP — hijacked netblocks and known spam operations (no auth).",
	},
	{
		id: "spamhaus-edrop",
		url: "https://www.spamhaus.org/drop/edrop.txt",
		kind: "ip-cidr",
		refreshHours: 12,
		description:
			"Spamhaus EDROP — extended DROP list of additional spammer netblocks (no auth).",
	},
	{
		// CrowdSec community blocklist — IPs reported by the CrowdSec Security
		// Engine network. Strongest signal on attacker infra used for web
		// scans / drive-by / exploit-kit hosting, exactly the kind of IPs
		// phishing redirect chains tend to terminate at.
		//
		// URL is intentionally a placeholder: there is no documented free,
		// no-auth public download URL for the community blocklist. Operators
		// must override via mailbox settings (`intel.feeds`) with their own
		// CrowdSec Console API endpoint and `auth_secret` pointing at a
		// Worker secret containing the API key. With the URL empty,
		// `resolveFeeds`'s `.filter((f) => f.url)` skips refresh — the entry
		// just makes the default discoverable so the override is `id`-keyed.
		// See README "Security" → "CrowdSec community blocklist" for the
		// override recipe.
		id: "crowdsec-community",
		url: "",
		kind: "ip-cidr",
		refreshHours: 6,
		description:
			"CrowdSec Community Blocklist — IPs reported by the CrowdSec network (operator-configured URL).",
	},
];
