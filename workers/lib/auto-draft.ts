// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

/**
 * Mail nobody expects an answer to: newsletters, notifications, automatic
 * replies and spam. Drafting for it costs a model call and fills Drafts.
 */

const NO_REPLY = /^(?:no[-_.]?reply|do[-_.]?not[-_.]?reply|mailer-daemon|postmaster|bounces?|notifications?|alerts?)(?:[-_.+]|$)/i;

export function skipsAutoDraft(mail: {
	sender: string | null | undefined;
	headers: Array<{ key?: string; value?: string }> | null | undefined;
	/** Classifier label, when the security pipeline ran. */
	label?: string | null;
}): boolean {
	if (mail.label === "spam") return true;
	if (NO_REPLY.test((mail.sender ?? "").split("@")[0])) return true;
	for (const { key, value } of mail.headers ?? []) {
		const v = (value ?? "").trim().toLowerCase();
		switch (key?.toLowerCase()) {
			case "list-unsubscribe":
			case "list-id":
				return true;
			case "precedence":
				if (v === "bulk" || v === "list" || v === "junk") return true;
				break;
			// RFC 3834: anything but "no" was sent by a machine.
			case "auto-submitted":
				if (v && v !== "no") return true;
				break;
		}
	}
	return false;
}
