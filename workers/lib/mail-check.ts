// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

/**
 * Hourly mail check. The cron sends a real email to a hidden mailbox. When it
 * comes back through Email Routing and `receiveEmail` stores and scans it, the
 * check passes and we ping an outside monitor. The monitor alerts when a ping
 * is late, so the alert never depends on this Worker or its mail. Setup is in
 * docs/mail-check.md.
 */

import { sendEmail } from "../email-sender";
import type { ReceiveEmailResult } from "../index";
import type { MailboxInbound } from "../providers/types";
import type { Env } from "../types";
import { getMailboxStub, MAIL_CHECK_LOCALPART } from "./email-helpers";
import { stripDefaultEqual } from "./mailbox-settings";

/** Outside `mailboxes/`, so it never shows up as a mailbox. */
const STATE_KEY = "mail-check/state.json";
/** The classifier sometimes times out, so a failed scan is tried again. */
const MAX_ATTEMPTS = 3;

const PING_TRIES = 3;
const PING_TIMEOUT_MS = 10_000;

interface MailCheckState {
	/** Subject of the message we are waiting for. */
	subject?: string;
	attempt?: number;
}

function addressOf(env: Env): string | null {
	const domain = (env.MAIL_CHECK_DOMAIN as string | undefined)?.trim().toLowerCase();
	return domain ? `${MAIL_CHECK_LOCALPART}@${domain}` : null;
}

/**
 * Tell the monitor that the check passed, or why it failed. Never throws: a
 * ping that doesn't get through is late, and the monitor alerts on that.
 */
async function ping(env: Env, problem?: string): Promise<void> {
	const base = env.MAIL_CHECK_PING_URL?.trim().replace(/\/+$/, "");
	if (!base) return;
	for (let i = 1; i <= PING_TRIES; i++) {
		try {
			const res = await fetch(problem ? `${base}/fail` : base, {
				method: "POST",
				body: problem ?? "ok",
				signal: AbortSignal.timeout(PING_TIMEOUT_MS),
			});
			if (res.ok) return;
			console.error(`mail check: ping ${i} of ${PING_TRIES} returned ${res.status}`);
		} catch (e) {
			console.error(`mail check: ping ${i} of ${PING_TRIES} failed:`, (e as Error).message);
		}
	}
}

async function readState(env: Env): Promise<MailCheckState> {
	const obj = await env.BUCKET.get(STATE_KEY);
	return obj ? await obj.json<MailCheckState>() : {};
}

async function send(env: Env, address: string, attempt: number): Promise<void> {
	const subject = `PhishSOC mail check ${crypto.randomUUID()}`;
	// Stored first: the message can arrive before send() returns.
	await env.BUCKET.put(STATE_KEY, JSON.stringify({ subject, attempt } satisfies MailCheckState));
	await sendEmail(env.EMAIL, {
		to: address,
		from: address,
		subject,
		text: "This is the hourly test that PhishSOC receives and scans mail. No action is needed.",
	});
}

/** Hourly cron. Does nothing until MAIL_CHECK_DOMAIN and MAIL_CHECK_PING_URL are set. */
export async function sendMailCheck(env: Env): Promise<void> {
	const address = addressOf(env);
	if (!address || !env.MAIL_CHECK_PING_URL) return;
	try {
		await startCheck(env, address);
	} catch (e) {
		const problem = `send failed: ${(e as Error).message}`;
		console.error(`mail check: ${problem}`);
		await ping(env, problem);
	}
}

async function startCheck(env: Env, address: string): Promise<void> {
	const key = `mailboxes/${address}.json`;
	if (!(await env.BUCKET.head(key))) {
		// Always scan, and never let a run of good messages skip the classifier.
		const settings = stripDefaultEqual({
			security: { enabled: true, trusted_auto_allow: false },
			autoDraft: { enabled: false },
		});
		await env.BUCKET.put(key, JSON.stringify(settings));
	}
	await send(env, address, 1);
}

/** Why the message doesn't count as received and scanned, or null when it does. */
export function mailCheckProblem(result: ReceiveEmailResult | null): string | null {
	if (!result) return "it was not processed";
	if (result.blocked) return "a blocklist rule stopped it";
	const verdict = result.verdict;
	if (!verdict) return "it was not scanned";
	if (verdict.scan_failed) return "the scan failed";
	// Triage decided without the classifier, which is a complete scan.
	if (verdict.triage) return null;
	const { label, reasoning } = verdict.classification;
	// "classifier output ..." is parseClassifierOutput on an unreadable answer.
	if (label === "unavailable" || label === "error" || reasoning.startsWith("classifier output ")) {
		return `the classifier gave no answer (${reasoning})`;
	}
	return null;
}

/** Mail to the hidden mailbox: the message we sent, or a stranger's. */
export async function receiveMailCheck(
	inbound: MailboxInbound,
	env: Env,
	ctx: ExecutionContext,
	receive: (inbound: MailboxInbound, env: Env, ctx: ExecutionContext) => Promise<ReceiveEmailResult | null>,
): Promise<void> {
	const state = await readState(env);
	if (!state.subject || inbound.parsedEmail.subject !== state.subject) {
		console.log("mail check: ignored a message that is not the current test");
		return;
	}

	const result = await receive(inbound, env, ctx);
	let problem = mailCheckProblem(result);
	if (result && !result.blocked) {
		// Null means the message was never stored.
		const deleted = await getMailboxStub(env, inbound.mailboxId).deleteEmail(result.messageId);
		if (deleted === null) problem = "it was not stored";
	}
	if (!problem) {
		await env.BUCKET.delete(STATE_KEY);
		await ping(env);
		return;
	}

	const attempt = state.attempt ?? 1;
	console.error(`mail check: attempt ${attempt} of ${MAX_ATTEMPTS} failed: ${problem}`);
	if (attempt < MAX_ATTEMPTS) await send(env, inbound.mailboxId, attempt + 1);
	else await ping(env, problem);
}
