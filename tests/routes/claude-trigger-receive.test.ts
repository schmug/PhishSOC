// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

/** receiveEmail starts Claude for a received message, using the stored settings and the deep-scan result. */

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { Email } from "postal-mime";
import type { MailboxInbound } from "../../workers/providers/types";
import type { Env } from "../../workers/types";

vi.mock("../../workers/lib/mailbox-settings", () => ({
	resolveMailboxSettings: vi.fn(),
	stripDefaultEqual: <T>(x: T) => x,
	YaraMailScannerSettings: { parse: (x: unknown) => x },
}));

vi.mock("../../workers/security", () => ({
	runSecurityPipeline: vi.fn(),
}));

vi.mock("../../workers/dmarc/ingest", () => ({
	isDmarcReport: vi.fn().mockReturnValue(false),
	ingestDmarcReport: vi.fn(),
	isDmarcRuf: vi.fn().mockReturnValue(false),
	ingestDmarcRuf: vi.fn(),
}));

vi.mock("../../workers/tlsrpt/ingest", () => ({
	isTlsRptReport: vi.fn().mockReturnValue(false),
	ingestTlsRptReport: vi.fn(),
}));

vi.mock("../../workers/intel/deep-scan", () => ({
	runDeepScan: vi.fn().mockResolvedValue({ added_score: 0, final_action: "allow", reasons: [] }),
}));

vi.mock("../../workers/security/yaramail-signal", () => ({
	fireYaraScan: vi.fn().mockResolvedValue(undefined),
}));

vi.mock("../../workers/lib/push-notify", () => ({ pushNewMail: vi.fn(async () => {}) }));

import { finalVerdict } from "../../workers/lib/claude-trigger";
import { pushNewMail } from "../../workers/lib/push-notify";
import { receiveEmail } from "../../workers/index";
import { resolveMailboxSettings } from "../../workers/lib/mailbox-settings";
import { runSecurityPipeline } from "../../workers/security";
import { runDeepScan } from "../../workers/intel/deep-scan";

const mockedResolve = vi.mocked(resolveMailboxSettings);
const mockedPipeline = vi.mocked(runSecurityPipeline);

const MAILBOX_ID = "inbox@example.com";
const RP_ORIGIN = "https://inbox.cortech.online";

function makeEmail(overrides: Partial<{ subject: string; from: { address: string; name: string } }> = {}): Email {
	return {
		subject: overrides.subject ?? "Invoice attached",
		from: overrides.from ?? { address: "alice@example.com", name: "Alice" },
		to: [{ address: MAILBOX_ID, name: "" }],
		headers: [],
		attachments: [],
	} as unknown as Email;
}

function makeNormalized(email: Email): MailboxInbound {
	return { kind: "mailbox", rawEmail: new ArrayBuffer(0), parsedEmail: email, mailboxId: MAILBOX_ID };
}

function makeMailboxStub() {
	return {
		createEmail: vi.fn().mockResolvedValue(undefined),
		moveEmail: vi.fn().mockResolvedValue(undefined),
		detachEmailFromThread: vi.fn().mockResolvedValue(undefined),
		findThreadBySubject: vi.fn().mockResolvedValue(null),
		countEmails: vi.fn().mockResolvedValue(0),
		recordPipelineRunStart: vi.fn().mockResolvedValue(undefined),
		recordPipelineRunComplete: vi.fn().mockResolvedValue(undefined),
		reserveClaudeRun: vi.fn().mockResolvedValue(true),
		notifyNewEmail: vi.fn().mockResolvedValue(undefined),
	};
}

function makeEnv(
	stub: ReturnType<typeof makeMailboxStub>,
	envOverrides: Partial<Env> & Record<string, unknown> = {},
): Env {
	return {
		BUCKET: { head: vi.fn().mockResolvedValue({ key: `mailboxes/${MAILBOX_ID}.json` }), put: vi.fn() },
		MAILBOX: { idFromName: vi.fn().mockReturnValue("do-id"), get: vi.fn().mockReturnValue(stub) },
		EMAIL_AGENT: {
			idFromName: vi.fn().mockReturnValue("agent-id"),
			get: vi.fn().mockReturnValue({ fetch: vi.fn().mockResolvedValue(new Response("ok")) }),
		},
		RP_ORIGIN,
		...envOverrides,
	} as unknown as Env;
}

/** Real `ExecutionContext.waitUntil` semantics: collect scheduled promises so
 *  a test can await them before asserting on the fire-and-forget dispatch. */
function makeCtx() {
	const scheduled: Promise<unknown>[] = [];
	const ctx = {
		waitUntil: (p: Promise<unknown>) => {
			scheduled.push(Promise.resolve(p));
		},
	} as unknown as ExecutionContext;
	return { ctx, settle: () => Promise.allSettled(scheduled) };
}

function makeSettings(overrides: { raw?: unknown; domain?: unknown; org?: unknown } = {}) {
	return {
		security: { enabled: true, ruf_ingestion: { enabled: false, retain_raw: false }, thresholds: {} },
		autoDraft: { enabled: false },
		raw: overrides.raw,
		domain: overrides.domain,
		org: overrides.org,
	} as unknown as Awaited<ReturnType<typeof resolveMailboxSettings>>;
}

const SECRET = "CLAUDE_TRIGGER_MAIL";
const FIRE_URL = "https://api.anthropic.com/v1/claude_code/routines/trig_abc/fire";
const secretEnv = { [SECRET]: JSON.stringify({ url: FIRE_URL, token: "tok" }) };
const on = { claudeTrigger: { enabled: true, secretName: SECRET } };

describe("receiveEmail — start Claude on new mail", () => {
	let fetchSpy: ReturnType<typeof vi.spyOn>;

	beforeEach(() => {
		vi.clearAllMocks();
		mockedPipeline.mockResolvedValue({
			verdict: { action: "allow", score: 12, signals: [], explanation: "" },
			skipped: false,
		} as never);
		fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(async () => new Response("{}"));
	});
	afterEach(() => vi.restoreAllMocks());

	async function receive(
		blobs: { mailbox?: unknown; org?: unknown },
		envOverrides: Record<string, unknown> = {},
	) {
		mockedResolve.mockResolvedValue(makeSettings());
		const stored: Record<string, unknown> = {
			[`mailboxes/${MAILBOX_ID}.json`]: blobs.mailbox ?? {},
			"org/settings.json": blobs.org,
		};
		const BUCKET = {
			head: vi.fn().mockResolvedValue({}),
			put: vi.fn(),
			get: vi.fn(async (key: string) => (stored[key] ? { json: async () => stored[key] } : null)),
		};
		const { ctx, settle } = makeCtx();
		const env = makeEnv(makeMailboxStub(), { ...secretEnv, BUCKET, ...envOverrides } as Partial<Env>);
		await receiveEmail(makeNormalized(makeEmail()), env, ctx);
		await settle();
		return fetchSpy.mock.calls.filter((call: unknown[]) => String(call[0]) === FIRE_URL);
	}

	it("starts Claude from the org setting, without the sender or subject", async () => {
		const calls = await receive({ org: on });
		expect(calls).toHaveLength(1);
		const body = String((calls[0]?.[1] as RequestInit).body);
		expect(body).toContain(MAILBOX_ID);
		expect(body).not.toContain("Invoice attached");
		expect(body).not.toContain("alice@example.com");
	});

	it("respects a mailbox that turned it off", async () => {
		expect(await receive({ mailbox: { claudeTrigger: { enabled: false } }, org: on })).toHaveLength(0);
	});

	it("does not start Claude for a mailbox it can't access", async () => {
		expect(await receive({ mailbox: { mcpAccess: "none" }, org: on })).toHaveLength(0);
		expect(await receive({ org: on }, { MCP_ALLOWED_DOMAINS: "other.test" })).toHaveLength(0);
	});

	it("does not start Claude for mail the deep scan quarantines", async () => {
		vi.mocked(runDeepScan).mockResolvedValueOnce({ added_score: 60, final_action: "quarantine", reasons: [] });
		expect(await receive({ org: on })).toHaveLength(0);
	});

	it("runs alongside the new mail webhook", async () => {
		const hook = "https://chat.googleapis.com/v1/spaces/AAA/messages";
		expect(await receive({ org: on }, { NEW_EMAIL_WEBHOOK_URL: hook })).toHaveLength(1);
		expect(fetchSpy.mock.calls.some((call: unknown[]) => String(call[0]) === hook)).toBe(true);
	});

	it("tells the push whether the mail was scanned", async () => {
		const scanned = async () => (await finalVerdict(vi.mocked(pushNewMail).mock.lastCall![2])).scanned;
		await receive({});
		expect(await scanned()).toBe(true);

		mockedPipeline.mockResolvedValueOnce({ verdict: null, skipped: true } as never);
		await receive({});
		expect(await scanned()).toBe(true);

		mockedPipeline.mockRejectedValueOnce(new Error("down"));
		await receive({});
		expect(await scanned()).toBe(false);

		vi.mocked(runDeepScan).mockImplementationOnce(() => {
			throw new Error("could not start");
		});
		await receive({});
		expect(await scanned()).toBe(false);
	});
});
