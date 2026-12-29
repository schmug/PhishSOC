// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

/**
 * The RFC Message-ID the email service gave a sent message, without angle
 * brackets, or null when the value isn't one.
 *
 * Cloudflare Email Service replaces any Message-ID we set and returns its own
 * from `send()`. Replies quote that one, so the Sent row has to hold it or the
 * reply can't be matched to the conversation.
 */
export function assignedMessageId(value: unknown): string | null {
	if (typeof value !== "string") return null;
	const id = value.trim().replace(/^<|>$/g, "");
	return /^[^\s<>@]+@[^\s<>@]+$/.test(id) ? id : null;
}

/**
 * Save the assigned Message-ID on a Sent row that was written before delivery.
 * Never throws: the email is already out.
 */
export async function saveAssignedMessageId(
	stub: unknown,
	emailId: string,
	sent: { messageId?: unknown } | null | undefined,
): Promise<void> {
	const id = assignedMessageId(sent?.messageId);
	if (!id) return;
	try {
		await (stub as { setSentMessageId(emailId: string, messageId: string): Promise<void> }).setSentMessageId(emailId, id);
	} catch (e) {
		console.error("Saving the sent Message-ID failed:", (e as Error).message);
	}
}
