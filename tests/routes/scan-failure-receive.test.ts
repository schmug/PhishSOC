// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

/** receiveEmail marks mail as not scanned when the synchronous scan throws. */

import type { Email } from "postal-mime";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { Env } from "../../workers/types";

vi.mock("../../workers/lib/mailbox-settings", async (importOriginal) => ({
	...(await importOriginal<typeof import("../../workers/lib/mailbox-settings")>()),
	resolveMailboxSettings: vi.fn(),
}));
vi.mock("../../workers/security", () => ({ runSecurityPipeline: vi.fn() }));
vi.mock("../../workers/intel/deep-scan", () => ({ runDeepScan: vi.fn() }));
vi.mock("../../workers/lib/push-notify", () => ({ pushNewMail: vi.fn(async () => {}) }));

import { receiveEmail } from "../../workers/index";
import { runDeepScan } from "../../workers/intel/deep-scan";
import { finalVerdict } from "../../workers/lib/claude-trigger";
import { resolveMailboxSettings } from "../../workers/lib/mailbox-settings";
import { pushNewMail } from "../../workers/lib/push-notify";
import { runSecurityPipeline } from "../../workers/security";

const MAILBOX_ID = "inbox@example.com";

function setup(enabled = true) {
	vi.mocked(resolveMailboxSettings).mockResolvedValue({
		security: { enabled, ruf_ingestion: { enabled: false }, thresholds: { tag: 25, quarantine: 60, block: 80 } },
		autoDraft: { enabled: false },
		raw: {},
	} as never);
	const stub = {
		createEmail: vi.fn(async () => {}),
		findThreadBySubject: vi.fn(async () => null),
		moveEmail: vi.fn(async () => {}),
		recordPipelineRunStart: vi.fn(async () => {}),
		recordPipelineRunComplete: vi.fn(async () => {}),
		notifyNewEmail: vi.fn(async () => {}),
		persistSecurityVerdict: vi.fn(async (_id: string, _v: { verdict_json: string; score: number }) => {}),
		insertUrls: vi.fn(async () => {}),
	};
	const env = {
		BUCKET: { head: vi.fn(async () => ({})), get: vi.fn(async () => null), put: vi.fn() },
		MAILBOX: { idFromName: () => "id", get: () => stub },
	} as unknown as Env;
	const receive = () =>
		receiveEmail(
			{
				kind: "mailbox",
				mailboxId: MAILBOX_ID,
				rawEmail: new ArrayBuffer(0),
				parsedEmail: {
					subject: "Hi",
					from: { address: "alice@example.net" },
					to: [{ address: MAILBOX_ID }],
					headers: [],
					html: '<a href="https://example.net/a">a</a>',
				} as unknown as Email,
			},
			env,
			{ waitUntil: vi.fn() } as unknown as ExecutionContext,
		);
	return { stub, receive };
}

const scanned = async () => (await finalVerdict(vi.mocked(pushNewMail).mock.lastCall![2])).scanned;

describe("receiveEmail when the scan throws", () => {
	beforeEach(() => {
		vi.clearAllMocks();
		vi.mocked(runSecurityPipeline).mockRejectedValue(new Error("down"));
		vi.mocked(runDeepScan).mockResolvedValue({ added_score: 0, final_action: "unchanged", reasons: [] });
	});

	it("leaves the mail in the Inbox, marked as not scanned, and runs the deep scan", async () => {
		const { stub, receive } = setup();
		const result = await receive();

		expect(stub.moveEmail).not.toHaveBeenCalled();
		const [id, stored] = stub.persistSecurityVerdict.mock.calls[0]!;
		expect(JSON.parse(stored.verdict_json)).toMatchObject({ action: "tag", score: 25, scan_failed: true });
		expect(stub.insertUrls).toHaveBeenCalledWith(id, [expect.objectContaining({ url: "https://example.net/a" })]);
		expect(runDeepScan).toHaveBeenCalledOnce();
		expect(result?.verdict?.action).toBe("tag");
		expect(await scanned()).toBe(false);
	});

	it("still delivers the mail when the mark can't be stored", async () => {
		const { stub, receive } = setup();
		stub.persistSecurityVerdict.mockRejectedValue(new Error("reset"));
		stub.insertUrls.mockRejectedValue(new Error("reset"));
		expect((await receive())?.verdict?.action).toBe("tag");
	});

	it("does not mark mail when scanning is off", async () => {
		const { stub, receive } = setup(false);
		await receive();
		expect(stub.persistSecurityVerdict).not.toHaveBeenCalled();
	});

	it("keeps a real verdict when a later step throws", async () => {
		vi.mocked(runSecurityPipeline).mockResolvedValue({
			verdict: { action: "quarantine", score: 70, signals: [], explanation: "" },
			skipped: false,
			stageTrace: [],
		} as never);
		const { stub, receive } = setup();
		stub.moveEmail.mockRejectedValue(new Error("reset"));
		expect((await receive())?.verdict?.action).toBe("quarantine");
		expect(stub.persistSecurityVerdict).not.toHaveBeenCalled();
	});
});
