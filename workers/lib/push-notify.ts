// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

/** Push a notification to every device that follows a mailbox. */

import type { MailboxDO } from "../durableObject";
import { SEND_REQUEST_TTL_MS } from "../durableObject/send-requests";
import type { Env } from "../types";
import { callerInAcl, readMailboxAcl } from "./mailbox-acl";
import { sendPush } from "./web-push";

/** A push holds about 4 KB, and the client chose these. */
const MAX_ADDRESS = 80;

/** What `public/sw.js` shows. `url` is a path on this app. */
export interface PushMessage {
	title: string;
	body: string;
	url: string;
	/** A later message with the same tag replaces the earlier one. */
	tag: string;
}

/**
 * Tell a mailbox's devices that a send request waits. It names the mailbox and
 * the To and Cc addresses only: the AI client wrote the rest, and it belongs on
 * the approval page, not on a lock screen. Never throws.
 */
export async function pushSendRequest(
	env: Env,
	stub: DurableObjectStub<MailboxDO>,
	{ mailboxId, requestId, to }: { mailboxId: string; requestId: string; to: string[] },
): Promise<void> {
	try {
		const devices = await stub.listPushDevices();
		if (devices.length === 0) return;
		const acl = await readMailboxAcl(env, mailboxId);
		const more = to.length > 2 ? ` and ${to.length - 2} more` : "";
		const message: PushMessage = {
			title: "Approve an email?",
			body: `From ${mailboxId} to ${to.slice(0, 2).map((a) => a.slice(0, MAX_ADDRESS)).join(", ")}${more}`,
			url: `/mailbox/${encodeURIComponent(mailboxId)}/send-requests/${encodeURIComponent(requestId)}`,
			tag: requestId,
		};
		await Promise.all(
			devices.map(async (device) => {
				// Someone removed from the mailbox stops getting its notifications.
				// Not deleted: their next visit may bring a group that lets them back in.
				if (!callerInAcl(acl, device.email, device.groups)) return;
				if ((await sendPush(env, device, message, SEND_REQUEST_TTL_MS / 1000)) === "gone") await stub.deletePushDevice(device.endpoint);
			}),
		);
	} catch (e) {
		console.error("push notification failed:", (e as Error).message);
	}
}
