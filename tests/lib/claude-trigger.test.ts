// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
	dispatchClaudeTrigger,
	readClaudeTrigger,
	reserveClaudeRun,
	resolveClaudeTriggerTarget,
	type ClaudeTriggerMail,
} from "../../workers/lib/claude-trigger";
import { stripDefaultEqual } from "../../workers/lib/mailbox-settings";
import { MailboxSettings, parseSettingsLenient } from "../../shared/mailbox-settings";

const SECRET = "CLAUDE_TRIGGER_MAIL";
const URL_OK = "https://api.anthropic.com/v1/claude_code/routines/trig_abc/fire";
const env = { [SECRET]: JSON.stringify({ url: URL_OK, token: "tok" }) };
const on = { enabled: true, secretName: SECRET };

const MB = "a@example.com";

/** R2 stub: a missing tier reads as absent, an Error rejects. */
function bucket(tiers: { mailbox?: unknown; domain?: unknown; org?: unknown }) {
	const blobs: Record<string, unknown> = {
		[`mailboxes/${MB}.json`]: tiers.mailbox ?? {},
		"domains/example.com.json": tiers.domain,
		"org/settings.json": tiers.org,
	};
	return {
		get: async (key: string) => {
			const blob = blobs[key];
			if (blob instanceof Error) throw blob;
			return blob === undefined ? null : { json: async () => blob };
		},
	} as unknown as Pick<R2Bucket, "get">;
}

describe("readClaudeTrigger", () => {
	it("is off when no tier sets it", async () => {
		expect(await readClaudeTrigger(bucket({}), MB)).toBeNull();
	});

	it("inherits org, then domain, then mailbox, as a whole block", async () => {
		const org = { claudeTrigger: { ...on, mail: "all", maxPerHour: 5 } };
		const domain = { claudeTrigger: { enabled: true, secretName: "CLAUDE_TRIGGER_DOMAIN" } };
		expect(await readClaudeTrigger(bucket({ org }), MB)).toEqual({ secretName: SECRET, mail: "all", maxPerHour: 5 });
		const fromDomain = { secretName: "CLAUDE_TRIGGER_DOMAIN", mail: "inbox", maxPerHour: 10 };
		expect(await readClaudeTrigger(bucket({ domain, org }), MB)).toEqual(fromDomain);
		expect(await readClaudeTrigger(bucket({ mailbox: { claudeTrigger: {} }, domain, org }), MB)).toEqual(fromDomain);
	});

	it.each([
		["turned off", { enabled: false }],
		["no explicit enable", { secretName: SECRET }],
		["no secret", { enabled: true }],
		["another secret family", { enabled: true, secretName: "HUB_API_KEY" }],
		["not an object", "yes"],
	])("a mailbox block with %s doesn't fall through to the org", async (_name, claudeTrigger) => {
		expect(await readClaudeTrigger(bucket({ mailbox: { claudeTrigger }, org: { claudeTrigger: on } }), MB)).toBeNull();
	});

	it("is off when a tier can't be read", async () => {
		expect(await readClaudeTrigger(bucket({ domain: new Error("r2"), org: { claudeTrigger: on } }), MB)).toBeNull();
	});
});

describe("claudeTrigger in stored settings", () => {
	it("keeps an explicit off through the strip pass and drops only an empty block", () => {
		expect(stripDefaultEqual({ claudeTrigger: { enabled: false } })).toEqual({
			claudeTrigger: { enabled: false },
		});
		expect(stripDefaultEqual({ claudeTrigger: {} })).toEqual({});
	});

	it("rejects another secret family on write and reads an invalid block as off", () => {
		const bad = { claudeTrigger: { enabled: true, secretName: "HUB_API_KEY" }, agentModel: "x" };
		expect(MailboxSettings.safeParse(bad).success).toBe(false);
		expect(parseSettingsLenient(MailboxSettings, bad)).toEqual({
			claudeTrigger: { enabled: false },
			agentModel: "x",
		});
	});
});

describe("resolveClaudeTriggerTarget", () => {
	it("reads the url and token", () => {
		expect(resolveClaudeTriggerTarget(env, SECRET)).toEqual({
			ok: true,
			target: { url: URL_OK, token: "tok" },
		});
	});

	it.each([
		["another host", "https://evil.example/v1/claude_code/routines/trig_abc/fire"],
		["a lookalike host", "https://api.anthropic.com.evil.example/v1/claude_code/routines/trig_abc/fire"],
		["userinfo", "https://api.anthropic.com@evil.example/v1/claude_code/routines/trig_abc/fire"],
		["another port", "https://api.anthropic.com:8443/v1/claude_code/routines/trig_abc/fire"],
		["http", "http://api.anthropic.com/v1/claude_code/routines/trig_abc/fire"],
		["another path", "https://api.anthropic.com/v1/messages"],
		["not a URL", "nope"],
	])("refuses %s without echoing the secret", (_name, url) => {
		const r = resolveClaudeTriggerTarget({ [SECRET]: JSON.stringify({ url, token: "s3cret" }) }, SECRET);
		expect(r.ok).toBe(false);
		expect(JSON.stringify(r)).not.toContain("s3cret");
	});

	it("refuses a missing secret, a non-JSON value and a name outside the prefix", () => {
		expect(resolveClaudeTriggerTarget({}, SECRET).ok).toBe(false);
		expect(resolveClaudeTriggerTarget({ [SECRET]: URL_OK }, SECRET).ok).toBe(false);
		expect(resolveClaudeTriggerTarget({ HUB_API_KEY: env[SECRET] }, "HUB_API_KEY").ok).toBe(false);
	});
});

describe("reserveClaudeRun", () => {
	it("allows up to the cap in a sliding hour", () => {
		const hour = 3_600_000;
		const first = reserveClaudeRun([], 2, 1000);
		const second = reserveClaudeRun(first.recent, 2, 2000);
		expect([first.allowed, second.allowed]).toEqual([true, true]);
		expect(reserveClaudeRun(second.recent, 2, 3000)).toEqual({ allowed: false, recent: [1000, 2000] });
		expect(reserveClaudeRun(second.recent, 2, 1000 + hour)).toEqual({
			allowed: true,
			recent: [2000, 1000 + hour],
		});
	});
});

describe("dispatchClaudeTrigger", () => {
	let fetchSpy: ReturnType<typeof vi.spyOn>;
	const mail: ClaudeTriggerMail = { mailboxId: MB, emailId: "id-1", folder: "inbox", verdict: "allow" };

	async function run(over: Partial<ClaudeTriggerMail> = {}, mailbox: Record<string, unknown> = {}, allowed = true) {
		const scheduled: Promise<unknown>[] = [];
		const reserve = vi.fn().mockResolvedValue(allowed);
		const BUCKET = bucket({ mailbox, org: { claudeTrigger: on } });
		dispatchClaudeTrigger({ ...env, BUCKET }, { waitUntil: (p) => void scheduled.push(p) }, { reserveClaudeRun: reserve }, { ...mail, ...over });
		await Promise.all(scheduled);
		return reserve;
	}

	beforeEach(() => {
		fetchSpy = vi.spyOn(globalThis, "fetch").mockResolvedValue(new Response("{}", { status: 200 }));
		vi.spyOn(console, "error").mockImplementation(() => {});
		vi.spyOn(console, "warn").mockImplementation(() => {});
	});
	afterEach(() => {
		vi.useRealTimers();
		vi.restoreAllMocks();
	});

	it("posts ids and verdict in `text`, with the token and version headers", async () => {
		await run();
		const [url, init] = fetchSpy.mock.calls[0] as [string, RequestInit];
		expect(url).toBe(URL_OK);
		expect(init.redirect).toBe("manual");
		expect(init.headers).toMatchObject({ authorization: "Bearer tok", "anthropic-version": "2023-06-01" });
		expect(JSON.parse(JSON.parse(init.body as string).text)).toEqual({
			source: "phishsoc",
			event: "new_mail",
			mailboxId: "a@example.com",
			emailId: "id-1",
			folder: "inbox",
			verdict: "allow",
		});
	});

	it("skips mail outside the inbox without using up the cap, unless set to all mail", async () => {
		const reserve = await run({ folder: "spam" });
		expect(reserve).not.toHaveBeenCalled();
		expect(fetchSpy).not.toHaveBeenCalled();
		await run({ folder: "quarantine", verdict: "quarantine" }, { claudeTrigger: { ...on, mail: "all" } });
		expect(fetchSpy).toHaveBeenCalledTimes(1);
	});

	it("skips mail the deep scan quarantines", async () => {
		await run({ deepScan: Promise.resolve("quarantine") });
		expect(fetchSpy).not.toHaveBeenCalled();
	});

	it("goes ahead when the deep scan fails or takes too long", async () => {
		await run({ deepScan: Promise.reject(new Error("x")) });
		expect(fetchSpy).toHaveBeenCalledTimes(1);
		vi.useFakeTimers();
		const pending = run({ deepScan: new Promise<string>(() => {}) });
		await vi.advanceTimersByTimeAsync(15_000);
		await pending;
		expect(fetchSpy).toHaveBeenCalledTimes(2);
	});

	it("skips a mailbox Claude has no access to", async () => {
		await run({}, { mcpAccess: "none" });
		expect(fetchSpy).not.toHaveBeenCalled();
	});

	it("stops at the hourly cap", async () => {
		await run({}, {}, false);
		expect(fetchSpy).not.toHaveBeenCalled();
	});

	it("never rejects when Anthropic is down", async () => {
		fetchSpy.mockRejectedValue(new Error("down"));
		await expect(run()).resolves.toBeDefined();
	});
});
