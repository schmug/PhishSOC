// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

/** What the sender of a received email wants. Separate from the security verdict. */

export const INTENTS = ["help", "key_request", "press", "security_report", "personal", "pitch", "notice"] as const;
export type Intent = (typeof INTENTS)[number];

/** Nobody waits for an answer to these. */
export const NO_ANSWER_INTENTS: readonly Intent[] = ["pitch", "notice"];

export const INTENT_LABEL: Record<Intent, string> = {
	help: "Needs help",
	key_request: "Wants a key",
	press: "Press or creator",
	security_report: "Security report",
	personal: "New message",
	pitch: "Pitch",
	notice: "Notice",
};

export function intentLabel(intent: string | null | undefined): string | null {
	return INTENT_LABEL[intent as Intent] ?? null;
}
