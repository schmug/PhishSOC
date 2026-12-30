// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

/**
 * Text someone typed but has not sent or saved. It lives in this tab only, so
 * it survives a closed composer, a reload, or Android dropping the tab from
 * memory, and is gone once the tab is closed.
 */

import type { ComposeOptions } from "~/hooks/useUIStore";

export interface UnsentFields {
	to: string;
	cc: string;
	bcc: string;
	showCcBcc: boolean;
	subject: string;
	body: string;
}

/** A suggested answer on Today that the person picked or changed. */
export interface UnsentAnswer {
	picked: number | null;
	text: string;
	/** What they were asking the assistant to change. */
	change: string;
}

const PREFIX = "phishsoc-unsent-";

/** One slot per thing being written: each reply, each draft, and the new message. */
export function unsentKey({ mode, originalEmail, draftEmail }: ComposeOptions): string {
	if (draftEmail) return `draft:${draftEmail.id}`;
	if (originalEmail) return `${mode}:${originalEmail.id}`;
	return "new";
}

export function readUnsent<T = UnsentFields>(key: string): T | null {
	if (typeof window === "undefined") return null;
	try {
		const raw = sessionStorage.getItem(PREFIX + key);
		return raw ? (JSON.parse(raw) as T) : null;
	} catch {
		return null;
	}
}

export function writeUnsent(key: string, fields: UnsentFields | UnsentAnswer | null) {
	try {
		if (fields) sessionStorage.setItem(PREFIX + key, JSON.stringify(fields));
		else sessionStorage.removeItem(PREFIX + key);
	} catch {
		/* storage full or blocked: the open composer still holds the text */
	}
}
