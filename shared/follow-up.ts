// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

/** Follow-ups: what a person or an agent still has to do about a conversation. */

import { z } from "zod";

export const MAX_FOLLOW_UP_NOTE = 500;

/** todo: someone has to act. waiting: the other side does. done: nothing left. */
export const FOLLOW_UP_STATES = ["todo", "waiting", "done"] as const;
export type FollowUpState = (typeof FOLLOW_UP_STATES)[number];

export const FollowUpInput = z.object({
	state: z.enum(FOLLOW_UP_STATES),
	/** todo: hide until then. waiting: remind if there is no reply by then. */
	dueAt: z
		.string()
		.refine((v) => !Number.isNaN(Date.parse(v)), "Use an ISO 8601 date or time")
		.nullish(),
	note: z.string().trim().max(MAX_FOLLOW_UP_NOTE).optional(),
});
export type FollowUpInput = z.infer<typeof FollowUpInput>;

/** An agent keeps a conversation this long after it last claimed, drafted or asked to send. */
export const CLAIM_TTL_MS = 2 * 60 * 60 * 1000;

/** Names that every agent could give, so they wouldn't tell two apart. */
const SHARED_NAMES = /^(?:(?:claude|anthropic|opus|sonnet|haiku|fable|chatgpt|codex|cursor|ai|llm|code|desktop|web|app|client|assistant|agent|bot|mcp)\b\W*)+$/i;

/** The name an agent answers under, which tells it apart from the others. */
export const AgentName = z
	.string("Give the name of your role, such as Support desk")
	.transform((v) => v.replace(/[^\p{L}\p{N} @._-]/gu, "").replace(/\s+/g, " ").trim())
	.pipe(
		z
			.string()
			.min(2, "Give the name of your role, such as Support desk")
			.max(40)
			.refine((v) => !SHARED_NAMES.test(v), "Give the name of your role, such as Support desk, not of the assistant"),
	);

/** The agent that is answering a conversation. */
export interface Claim {
	agent: string;
	/** Null while its answer waits for a person's approval. */
	expires_at: string | null;
}

export type ClaimResult =
	| {
			status: "claimed";
			thread_id: string;
			until: string;
			has_draft: boolean;
			already_answered: boolean;
			awaiting_approval: boolean;
			/** What was last set, unless they wrote again since. Without it an agent would redo a finished conversation. */
			follow_up: { state: FollowUpState; note: string; set_by: string; updated_at: string } | null;
	  }
	/** `until` is null while an answer waits for a person's approval. */
	| { status: "held"; by: string; until: string | null }
	| { status: "not_found" };

/** What is stored for one conversation. */
export interface FollowUp {
	thread_id: string;
	state: FollowUpState;
	due_at: string | null;
	note: string;
	set_by: string;
	set_by_agent: number;
	updated_at: string;
	notified: number;
}

/** Why a conversation is on the list. */
export type FollowUpReason =
	/** They answered, and nobody here has since. */
	| "replied"
	/** Someone wrote for the first time and wants an answer. */
	| "asked"
	/** Someone put it on the list. */
	| "flagged"
	/** Its reminder is due. */
	| "due"
	/** Still no answer by the date set. */
	| "no_reply"
	/** Hidden until its date. */
	| "scheduled"
	/** The other side's turn. */
	| "waiting";

export interface FollowUpItem {
	thread_id: string;
	/** Newest message to open. */
	email_id: string;
	subject: string | null;
	sender: string | null;
	date: string | null;
	/** What the newest message's sender wants, see shared/intent.ts. */
	intent: string | null;
	reason: FollowUpReason;
	due_at: string | null;
	note: string;
	/** An email address, or an agent's name with `set_by_agent`. Null when nobody set it. */
	set_by: string | null;
	set_by_agent: boolean;
	has_draft: boolean;
	/** The draft holds several answers to choose from. */
	has_choice: boolean;
	/** The agent answering it now. */
	claimed_by: string | null;
}

export interface AgentAction {
	id: number;
	at: string;
	actor: string;
	action: AgentActionKind;
	email_id: string | null;
	thread_id: string | null;
	subject: string | null;
	/** Folder moved to, "read" or "unread", or a follow-up state. */
	detail: string | null;
	can_undo: boolean;
	undone: boolean;
}

export type AgentActionKind = "draft" | "move" | "mark" | "delete" | "follow_up" | "send";

export interface TodayResponse {
	needs_you: Array<FollowUpItem & { mailbox: string }>;
	later: Array<FollowUpItem & { mailbox: string }>;
	approvals: Array<{ mailbox: string; id: string; subject: string; to: string[]; created_at: number }>;
	unread: number;
	actions: Array<AgentAction & { mailbox: string }>;
	/** Mailboxes that could not be read. */
	failed: string[];
}
