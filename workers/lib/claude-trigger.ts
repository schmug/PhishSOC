// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

/**
 * Start a Claude scheduled task (a "routine") when mail arrives.
 *
 * PhishSOC POSTs to the task's own API trigger, Anthropic starts a session with
 * the task's saved prompt, and Claude reads the message back through the
 * PhishSOC MCP server. API reference:
 * https://platform.claude.com/docs/en/api/claude-code/routines-fire
 *
 * This is separate from the new-mail webhook (`new-email-notify.ts`), so a
 * mailbox can notify a chat channel and start Claude.
 *
 * Email is written by outsiders, so the design keeps it out of the trigger:
 *   - The request carries ids, folder and verdict only. Sender, subject and
 *     body are never sent; Claude has to fetch them over MCP, where the
 *     mailbox's access level applies.
 *   - A mailbox whose effective MCP access is "none" never starts Claude.
 *   - It waits for the deep scan, so mail quarantined late doesn't start a run.
 *   - Each mailbox has an hourly cap, which also bounds a mail flood or a loop
 *     where Claude's own mail lands in another mailbox.
 *   - The destination must be Anthropic's fire endpoint, so a settings write or
 *     a mistyped secret can't send the token anywhere else.
 *
 * Fire-and-forget: a failure is logged and never affects email receipt.
 */

import {
	CLAUDE_TRIGGER_SECRET_PREFIX,
	ClaudeTriggerSettings,
	DEFAULT_CLAUDE_TRIGGER_MAX_PER_HOUR,
} from "../../shared/claude-trigger";
import { Folders } from "../../shared/folders";
import { parseMcpScope, readMcpAccess, type McpScopeEnv } from "../mcp/scope";
import type { AlertExecutionContext } from "./security-alert";
import { resolveTieredSetting } from "./tiered-setting";

const FIRE_TIMEOUT_MS = 10_000;
/** `waitUntil` work is cancelled about 30s after the handler returns. */
const FINAL_VERDICT_WAIT_MS = 15_000;
const HOUR_MS = 60 * 60 * 1000;
const ANTHROPIC_VERSION = "2023-06-01";
const FIRE_HOST = "api.anthropic.com";
const FIRE_PATH = /^\/v1\/claude_code\/routines\/[A-Za-z0-9_-]+\/fire$/;

export interface ResolvedClaudeTrigger {
	secretName: string;
	mail: "inbox" | "all";
	maxPerHour: number;
}

/** One tier's block. Null = not set here. An invalid block is off, never "not set". */
function storedClaudeTrigger(blob: unknown): ClaudeTriggerSettings | null {
	const block = (blob as { claudeTrigger?: unknown } | null)?.claudeTrigger;
	if (block === undefined) return null;
	const parsed = ClaudeTriggerSettings.safeParse(block);
	if (!parsed.success) return { enabled: false };
	return Object.keys(parsed.data).length === 0 ? null : parsed.data;
}

/**
 * The trigger that applies to a mailbox, or null when it is off. Whole-block
 * override, mailbox > domain > org; a tier that can't be read counts as off.
 * `enabled` must be explicitly true, and an enabled block with no secret is off
 * rather than falling through to a wider tier.
 */
export async function readClaudeTrigger(
	bucket: Pick<R2Bucket, "get">,
	mailboxId: string,
): Promise<ResolvedClaudeTrigger | null> {
	const resolved = await resolveTieredSetting<ClaudeTriggerSettings>(bucket, mailboxId, {
		read: storedClaudeTrigger,
		onFailure: { enabled: false },
	});
	const block = resolved?.value;
	if (block?.enabled !== true || !block.secretName) return null;
	return {
		secretName: block.secretName,
		mail: block.mail === "all" ? "all" : "inbox",
		maxPerHour: block.maxPerHour ?? DEFAULT_CLAUDE_TRIGGER_MAX_PER_HOUR,
	};
}

export interface ClaudeTriggerTarget {
	url: string;
	token: string;
}

export type ClaudeTriggerTargetResolution =
	| { ok: true; target: ClaudeTriggerTarget }
	| { ok: false; error: string };

/**
 * Read the fire URL and token from a Worker Secret. The prefix is checked again
 * here because a hand-edited settings blob never passes the schema. Errors name
 * the secret, never its value.
 */
export function resolveClaudeTriggerTarget(
	env: unknown,
	secretName: string,
): ClaudeTriggerTargetResolution {
	if (!secretName.startsWith(CLAUDE_TRIGGER_SECRET_PREFIX)) {
		return { ok: false, error: `Secret name must start with ${CLAUDE_TRIGGER_SECRET_PREFIX}.` };
	}
	const value = (env as Record<string, unknown>)[secretName];
	if (typeof value !== "string" || value.trim() === "") {
		return { ok: false, error: `The Worker has no secret named ${secretName}.` };
	}

	let parsed: unknown;
	try {
		parsed = JSON.parse(value);
	} catch {
		parsed = null;
	}
	const { url, token } = (parsed && typeof parsed === "object" ? parsed : {}) as {
		url?: unknown;
		token?: unknown;
	};
	if (typeof url !== "string" || typeof token !== "string" || !url.trim() || !token.trim()) {
		return { ok: false, error: `${secretName} must be JSON like {"url": "...", "token": "..."}.` };
	}

	let fire: URL | null = null;
	try {
		fire = new URL(url.trim());
	} catch {
		// Reported below with every other unusable URL.
	}
	if (
		!fire ||
		fire.protocol !== "https:" ||
		fire.host !== FIRE_HOST ||
		!FIRE_PATH.test(fire.pathname)
	) {
		return {
			ok: false,
			error: `The url in ${secretName} is not a Claude fire URL (https://${FIRE_HOST}/v1/claude_code/routines/.../fire).`,
		};
	}
	return { ok: true, target: { url: `${fire.origin}${fire.pathname}`, token: token.trim() } };
}

export interface ClaudeTriggerEvent {
	event: "new_mail" | "test";
	mailboxId?: string;
	emailId?: string;
	folder?: string;
	/** Final verdict action, or null when the security pipeline is off. */
	verdict?: string | null;
}

export type ClaudeFireResult =
	| { ok: true; status: number; sessionUrl: string | null }
	| { ok: false; status: number };

/** POST one event to the fire endpoint. Rejects on a transport failure. */
export async function fireClaudeTrigger(
	target: ClaudeTriggerTarget,
	event: ClaudeTriggerEvent,
): Promise<ClaudeFireResult> {
	const res = await fetch(target.url, {
		method: "POST",
		headers: {
			authorization: `Bearer ${target.token}`,
			"anthropic-version": ANTHROPIC_VERSION,
			"content-type": "application/json",
		},
		body: JSON.stringify({ text: JSON.stringify({ source: "phishsoc", ...event }) }),
		// The token must not follow a redirect to another host.
		redirect: "manual",
		signal: AbortSignal.timeout(FIRE_TIMEOUT_MS),
	});
	if (!res.ok) return { ok: false, status: res.status };
	const data = (await res.json().catch(() => null)) as {
		claude_code_session_url?: unknown;
	} | null;
	const sessionUrl = data?.claude_code_session_url;
	return {
		ok: true,
		status: res.status,
		sessionUrl:
			typeof sessionUrl === "string" && sessionUrl.startsWith("https://claude.ai/")
				? sessionUrl
				: null,
	};
}

/**
 * Sliding one-hour window. Returns the timestamps to store and whether this
 * run may start.
 */
export function reserveClaudeRun(
	recent: number[],
	maxPerHour: number,
	now: number,
): { allowed: boolean; recent: number[] } {
	const kept = recent.filter((t) => t > now - HOUR_MS && t <= now);
	if (kept.length >= maxPerHour) return { allowed: false, recent: kept };
	return { allowed: true, recent: [...kept, now] };
}

/** What the pipeline knows about a message when `receiveEmail` hands it on. */
export interface ReceivedMail {
	/** Folder after the synchronous verdict. */
	folder: string;
	verdict: string | null;
	/**
	 * Settles with the deep scan's action, or "unchanged"/null when it left the
	 * verdict alone.
	 */
	deepScan?: Promise<string | null>;
}

export interface ClaudeTriggerMail extends ReceivedMail {
	mailboxId: string;
	emailId: string;
}

/**
 * Folder and verdict once the deep scan is done, or after 15 seconds.
 * `scanned` is false when the scan failed or was still running by then.
 */
export async function finalVerdict(
	mail: ReceivedMail,
): Promise<{ folder: string; verdict: string | null; scanned: boolean }> {
	const sync = { folder: mail.folder, verdict: mail.verdict, scanned: true };
	if (!mail.deepScan) return sync;
	let timer: ReturnType<typeof setTimeout> | undefined;
	const timeout = new Promise<null>((resolve) => {
		timer = setTimeout(() => resolve(null), FINAL_VERDICT_WAIT_MS);
	});
	const action = await Promise.race([mail.deepScan.catch(() => null), timeout]);
	clearTimeout(timer);
	if (!action) return { ...sync, scanned: false };
	if (action === "unchanged") return sync;
	return {
		folder: action === "quarantine" || action === "block" ? Folders.QUARANTINE : mail.folder,
		verdict: action,
		scanned: true,
	};
}

/** Start Claude for one received message, if this mailbox's settings say so. */
export function dispatchClaudeTrigger(
	env: McpScopeEnv & { BUCKET: Pick<R2Bucket, "get"> },
	ctx: AlertExecutionContext | undefined,
	mailbox: { reserveClaudeRun(maxPerHour: number): Promise<boolean> },
	mail: ClaudeTriggerMail,
): void {
	const run = async () => {
		const trigger = await readClaudeTrigger(env.BUCKET, mail.mailboxId);
		if (!trigger) return;
		const access = await readMcpAccess(env.BUCKET, parseMcpScope(env), mail.mailboxId);
		if (access === null || access === "none") return;

		const resolution = resolveClaudeTriggerTarget(env, trigger.secretName);
		if (!resolution.ok) {
			console.error(`claude trigger: ${resolution.error}`);
			return;
		}
		const { folder, verdict } = await finalVerdict(mail);
		if (trigger.mail === "inbox" && folder !== Folders.INBOX) return;
		if (!(await mailbox.reserveClaudeRun(trigger.maxPerHour))) {
			console.warn(`claude trigger: hourly limit of ${trigger.maxPerHour} reached for ${mail.mailboxId}`);
			return;
		}
		const result = await fireClaudeTrigger(resolution.target, {
			event: "new_mail",
			mailboxId: mail.mailboxId,
			emailId: mail.emailId,
			folder,
			verdict,
		});
		if (!result.ok) console.error(`claude trigger returned ${result.status}`);
	};

	const request = run().catch((err: unknown) => {
		console.error("claude trigger failed:", err instanceof Error ? err.message : String(err));
	});
	ctx?.waitUntil(request);
}
