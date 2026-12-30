// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

import type { Email } from "postal-mime";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("../../workers/security", () => ({ runSecurityPipeline: vi.fn() }));
vi.mock("../../workers/intel/deep-scan", () => ({ runDeepScan: vi.fn() }));
vi.mock("../../workers/lib/push-notify", () => ({ pushNewMail: vi.fn(async () => {}) }));
vi.mock("../../workers/lib/new-email-notify", async (importOriginal) => ({
	...(await importOriginal<typeof import("../../workers/lib/new-email-notify")>()),
	dispatchNewEmailNotification: vi.fn(),
}));
vi.mock("../../workers/lib/claude-trigger", async (importOriginal) => ({
	...(await importOriginal<typeof import("../../workers/lib/claude-trigger")>()),
	dispatchClaudeTrigger: vi.fn(),
}));

import { receiveEmail } from "../../workers/index";
import { runDeepScan } from "../../workers/intel/deep-scan";
import { dispatchClaudeTrigger } from "../../workers/lib/claude-trigger";
import { listMailboxes } from "../../workers/lib/email-helpers";
import { receiveMailCheck, sendMailCheck } from "../../workers/lib/mail-check";
import { resolveMailboxSettings } from "../../workers/lib/mailbox-settings";
import { dispatchNewEmailNotification } from "../../workers/lib/new-email-notify";
import { pushNewMail } from "../../workers/lib/push-notify";
import { runSecurityPipeline } from "../../workers/security";
import type { Env } from "../../workers/types";

const ADDRESS = "phishsoc-mail-check@example.com";
const PING = "https://ping.example/abc";

const scanned = (classification: object, extra: object = {}) =>
	({
		verdict: { action: "allow", score: 0, signals: [], explanation: "", classification, ...extra },
		skipped: false,
		stageTrace: [],
	}) as never;
const SAFE = { label: "safe", confidence: 1, reasoning: "" };

function setup(vars: Record<string, string> = {}) {
	const objects = new Map<string, string>();
	const sent: { to: string; from: string; subject: string }[] = [];
	const stored = new Set<string>();
	const stub = {
		createEmail: vi.fn(async (_folder: string, email: { id: string }) => void stored.add(email.id)),
		deleteEmail: vi.fn(async (id: string) => (stored.delete(id) ? [] : null)),
		findThreadBySubject: vi.fn(async () => null),
		moveEmail: vi.fn(async () => true),
		recordPipelineRunStart: vi.fn(async () => {}),
		recordPipelineRunComplete: vi.fn(async () => {}),
		persistSecurityVerdict: vi.fn(async () => {}),
		insertUrls: vi.fn(async () => {}),
		notifyNewEmail: vi.fn(async () => {}),
	};
	const agentFetch = vi.fn(async () => new Response());
	const env = {
		MAIL_CHECK_DOMAIN: "example.com",
		MAIL_CHECK_PING_URL: PING,
		...vars,
		BUCKET: {
			head: async (k: string) => (objects.has(k) ? {} : null),
			get: async (k: string) => (objects.has(k) ? { json: async () => JSON.parse(objects.get(k)!) } : null),
			put: async (k: string, v: string) => void objects.set(k, v),
			delete: async (k: string) => void objects.delete(k),
			list: async () => ({ objects: [...objects.keys()].filter((k) => k.startsWith("mailboxes/")).map((key) => ({ key })) }),
		},
		EMAIL: { send: vi.fn(async (m: (typeof sent)[number]) => (sent.push(m), { messageId: "m" })) },
		MAILBOX: { idFromName: (n: string) => n, get: () => stub },
		EMAIL_AGENT: { idFromName: (n: string) => n, get: () => ({ fetch: agentFetch }) },
	} as unknown as Env;
	const ctx = { waitUntil: vi.fn() } as unknown as ExecutionContext;
	const arrive = (subject = sent.at(-1)!.subject) =>
		receiveMailCheck(
			{
				kind: "mailbox",
				mailboxId: ADDRESS,
				rawEmail: new ArrayBuffer(0),
				parsedEmail: { subject, from: { address: ADDRESS }, to: [{ address: ADDRESS }], headers: [], text: "t" } as unknown as Email,
			},
			env,
			ctx,
			receiveEmail,
		);
	return { env, stub, stored, sent, objects, agentFetch, arrive };
}

/** Every ping so far, as [url, body]. */
const fetchMock = vi.fn(async (_url: string, _init: { body: string }) => new Response("OK"));
const pings = () => fetchMock.mock.calls.map(([url, init]) => [url, init.body]);
const PASSED = [[PING, "ok"]];

describe("hourly mail check", () => {
	beforeEach(() => {
		vi.clearAllMocks();
		vi.stubGlobal("fetch", fetchMock);
		vi.spyOn(console, "error").mockImplementation(() => {});
		vi.mocked(runSecurityPipeline).mockResolvedValue(scanned(SAFE));
	});
	afterEach(() => {
		vi.unstubAllGlobals();
		vi.restoreAllMocks();
	});

	it("pings only once the message is received and scanned, and leaves nothing behind", async () => {
		const t = setup();
		await sendMailCheck(t.env);
		expect(t.sent).toEqual([expect.objectContaining({ to: ADDRESS, from: ADDRESS })]);
		expect(pings()).toEqual([]);

		await t.arrive();
		expect(pings()).toEqual(PASSED);
		expect(t.stub.createEmail).toHaveBeenCalledOnce();
		expect(t.stored.size).toBe(0);
	});

	it("tells nobody about the test message and hides its mailbox", async () => {
		const t = setup();
		await sendMailCheck(t.env);
		t.objects.set("mailboxes/support@example.com.json", "{}");
		await t.arrive();

		expect(t.stub.notifyNewEmail).not.toHaveBeenCalled();
		expect(dispatchNewEmailNotification).not.toHaveBeenCalled();
		expect(dispatchClaudeTrigger).not.toHaveBeenCalled();
		expect(pushNewMail).not.toHaveBeenCalled();
		expect(runDeepScan).not.toHaveBeenCalled();
		expect(t.agentFetch).not.toHaveBeenCalled();
		expect((await listMailboxes(t.env.BUCKET)).map((m) => m.id)).toEqual(["support@example.com"]);
	});

	it.each([
		["the scan throws", () => vi.mocked(runSecurityPipeline).mockRejectedValue(new Error("down"))],
		["the scan is skipped", () => vi.mocked(runSecurityPipeline).mockResolvedValue({ verdict: null, skipped: true, stageTrace: [] })],
		["the classifier errors", () => vi.mocked(runSecurityPipeline).mockResolvedValue(scanned({ label: "error", confidence: 0.3, reasoning: "x" }))],
		["the classifier times out", () => vi.mocked(runSecurityPipeline).mockResolvedValue(scanned({ label: "unavailable", confidence: 0, reasoning: "x" }))],
		["the classifier talks nonsense", () => vi.mocked(runSecurityPipeline).mockResolvedValue(scanned({ label: "suspicious", confidence: 0.3, reasoning: "classifier output not JSON" }))],
	])("reports the failure after 3 tries when %s", async (_name, breakIt) => {
		breakIt();
		const t = setup();
		await sendMailCheck(t.env);
		await t.arrive();
		await t.arrive();
		expect(pings()).toEqual([]);
		await t.arrive();
		expect(t.sent).toHaveLength(3);
		expect(t.stored.size).toBe(0);
		expect(pings()).toEqual([[`${PING}/fail`, expect.stringMatching(/scan|classifier/)]]);
	});

	it("passes when a retry is scanned", async () => {
		vi.mocked(runSecurityPipeline).mockRejectedValueOnce(new Error("blip"));
		const t = setup();
		await sendMailCheck(t.env);
		await t.arrive();
		await t.arrive();
		expect(pings()).toEqual(PASSED);
	});

	it("fails when the message is not stored", async () => {
		const t = setup();
		t.stub.createEmail.mockResolvedValue(undefined);
		await sendMailCheck(t.env);
		for (let i = 0; i < 3; i++) await t.arrive();
		expect(pings()).toEqual([[`${PING}/fail`, "it was not stored"]]);
	});

	it("ignores mail from anyone else", async () => {
		const t = setup();
		await sendMailCheck(t.env);
		await t.arrive("PhishSOC mail check");
		expect(runSecurityPipeline).not.toHaveBeenCalled();
		expect(pings()).toEqual([]);
	});

	it("reports a test email that can't be sent", async () => {
		const t = setup();
		vi.mocked(t.env.EMAIL.send).mockRejectedValue(new Error("not onboarded"));
		await sendMailCheck(t.env);
		expect(pings()).toEqual([[`${PING}/fail`, "send failed: not onboarded"]]);
	});

	it("tries a ping again, so one network blip isn't an alert", async () => {
		fetchMock.mockRejectedValueOnce(new Error("reset")).mockResolvedValueOnce(new Response("", { status: 500 }));
		const t = setup();
		await sendMailCheck(t.env);
		await t.arrive();
		expect(pings()).toEqual([...PASSED, ...PASSED, ...PASSED]);
	});

	it("scans its own mailbox whatever the wider settings say", async () => {
		const t = setup();
		t.objects.set("domains/example.com.json", JSON.stringify({ security: { enabled: false } }));
		await sendMailCheck(t.env);
		const { security, autoDraft } = await resolveMailboxSettings(t.env, ADDRESS);
		expect(security).toMatchObject({ enabled: true, trusted_auto_allow: false });
		expect(autoDraft.enabled).toBe(false);
	});

	it.each([{ MAIL_CHECK_DOMAIN: "" }, { MAIL_CHECK_PING_URL: "" }])("does nothing with %o", async (vars) => {
		const t = setup(vars);
		await sendMailCheck(t.env);
		expect(t.sent).toEqual([]);
		expect(t.objects.size).toBe(0);
		expect(pings()).toEqual([]);
	});
});
