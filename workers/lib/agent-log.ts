// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

/** Keeps a record of what agents change, shown on the Today page with undo. */

import type { AgentActionKind } from "../../shared/follow-up";
import type { ActionTarget } from "../durableObject/follow-ups";
import type { Env } from "../types";
import { getMailboxStub } from "./email-helpers";

/**
 * Run one agent action and record it if it worked. A failure to record never
 * fails the action, which has already happened.
 */
export async function logged<T extends object>(
	env: Env,
	mailboxId: string,
	action: {
		actor: string;
		action: AgentActionKind;
		/** The email acted on, when it exists beforehand. */
		emailId?: string;
		detail?: string;
		/** The email the action created. */
		created?: (result: T) => string | undefined;
	},
	run: () => Promise<T>,
): Promise<T> {
	const stub = getMailboxStub(env, mailboxId);
	const { actor, action: kind, emailId, detail, created } = action;
	let before: ActionTarget | null = null;
	const failed = (e: unknown) => console.error("agent log failed:", (e as Error).message);
	if (emailId) {
		try {
			before = await stub.getActionTarget(emailId);
		} catch (e) {
			failed(e);
		}
	}
	const result = await run();
	if ("error" in result) return result;
	try {
		await stub.recordAgentAction({ actor, action: kind, detail, before, emailId: emailId ?? created?.(result) });
	} catch (e) {
		failed(e);
	}
	return result;
}
