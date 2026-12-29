// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

/**
 * Whether a received message goes to Spam instead of the Inbox (issue #736).
 * This only picks a folder: it never changes the verdict, and quarantine and
 * block always win.
 */

import type { FinalVerdict } from "./verdict";

export const DEFAULT_SPAM_FOLDER_MIN_CONFIDENCE = 0.9;

export function goesToSpam(
	verdict: Pick<FinalVerdict, "action" | "classification" | "triage"> | null,
	opts: {
		/** `security.spam_folder_min_confidence`; null turns this off. */
		minConfidence: number | null | undefined;
		learningMode: boolean | undefined;
		/** We have written to this sender, or this answers a message we hold. */
		knownContact: boolean;
	},
): boolean {
	if (!verdict || typeof opts.minConfidence !== "number" || opts.learningMode || opts.knownContact) return false;
	if (verdict.action !== "allow" && verdict.action !== "tag") return false;
	// A triage tier decided without the classifier, allowlisted senders included.
	if (verdict.triage) return false;
	const { label, confidence } = verdict.classification ?? {};
	return label === "spam" && confidence >= opts.minConfidence;
}
