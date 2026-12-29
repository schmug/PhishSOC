// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

/** Push a notification to every device that follows a mailbox. */

import { Folders } from "../../shared/folders";
import type { MailboxDO } from "../durableObject";
import { PUSH_DETAILS_TTL_MS, type PushDevice } from "../durableObject/push-subscriptions";
import { SEND_REQUEST_TTL_MS } from "../durableObject/send-requests";
import type { FollowUpItem } from "../../shared/follow-up";
import type { Env } from "../types";
import { finalVerdict, type ReceivedMail } from "./claude-trigger";
import { callerInAcl, readMailboxAcl } from "./mailbox-acl";
import { sendPush } from "./web-push";

/** A push holds about 4 KB, and outsiders chose these. */
const MAX_ADDRESS = 80;
const MAX_SUBJECT = 120;
/** A phone that was off for longer than this has the inbox to catch up with. */
const NEW_MAIL_TTL_SECONDS = 24 * 60 * 60;

/** What `public/sw.js` shows. `url` is a path on this app. */
export interface PushMessage {
	title: string;
	body: string;
	url: string;
	/** A later message with the same tag replaces the earlier one. */
	tag: string;
}

type ListedDevice = PushDevice & { seenAt: number };

/** Send to these devices. Never throws. */
async function pushToDevices(
	env: Env,
	stub: DurableObjectStub<MailboxDO>,
	mailboxId: string,
	devices: ListedDevice[],
	messageFor: (device: ListedDevice) => PushMessage,
	ttlSeconds: number,
): Promise<void> {
	try {
		const acl = await readMailboxAcl(env, mailboxId);
		await Promise.all(
			devices.map(async (device) => {
				// Someone removed from the mailbox stops getting its notifications.
				// Not deleted: their next visit may bring a group that lets them back in.
				if (!callerInAcl(acl, device.email, device.groups)) return;
				if ((await sendPush(env, device, messageFor(device), ttlSeconds)) === "gone") await stub.deletePushDevice(device.endpoint);
			}),
		);
	} catch (e) {
		console.error("push notification failed:", (e as Error).message);
	}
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
	const devices = await listDevices(stub);
	if (devices.length === 0) return;
	const more = to.length > 2 ? ` and ${to.length - 2} more` : "";
	const message: PushMessage = {
		title: "Approve an email?",
		body: `From ${mailboxId} to ${to.slice(0, 2).map((a) => a.slice(0, MAX_ADDRESS)).join(", ")}${more}`,
		url: `/mailbox/${encodeURIComponent(mailboxId)}/send-requests/${encodeURIComponent(requestId)}`,
		tag: requestId,
	};
	await pushToDevices(env, stub, mailboxId, devices, () => message, SEND_REQUEST_TTL_MS / 1000);
}

/** One line of outsider text: no line breaks, control or direction characters. */
function oneLine(text: string, max: number): string {
	const clean = text.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]+/gu, " ").trim();
	const chars = [...clean];
	return chars.length > max ? `${chars.slice(0, max).join("")}…` : clean;
}

interface NewMail {
	mailboxId: string;
	emailId: string;
	sender: string;
	subject: string;
}

/**
 * An outsider wrote the sender and the subject, so our own words come first,
 * and the sender is the address, not the display name.
 */
export function newMailMessage({ mailboxId, emailId, sender, subject }: NewMail): PushMessage {
	return {
		title: `Email from ${oneLine(sender, MAX_ADDRESS) || "an unknown sender"}`,
		body: `${oneLine(subject, MAX_SUBJECT) || "(no subject)"}\nTo ${mailboxId}`,
		url: `/mailbox/${encodeURIComponent(mailboxId)}/emails/${Folders.INBOX}?email=${encodeURIComponent(emailId)}`,
		tag: emailId,
	};
}

/**
 * Tell the devices that asked for new mail about one message, if it is still
 * unread in the inbox once the deep scan is done. Never throws.
 *
 * The sender and subject stay out when the scan didn't finish, because the mail
 * may still turn out to be phishing. They also stay out for a device not opened
 * for a week: someone who lost access keeps their last known groups.
 */
export async function pushNewMail(
	env: Env,
	stub: DurableObjectStub<MailboxDO>,
	mail: ReceivedMail & NewMail,
): Promise<void> {
	if (mail.folder !== Folders.INBOX) return;
	const devices = (await listDevices(stub)).filter((d) => d.newMail);
	if (devices.length === 0) return;
	const { folder, scanned } = await finalVerdict(mail);
	if (folder !== Folders.INBOX) return;
	const now = await stub.getEmail(mail.emailId).catch(() => null);
	if (now?.folder_id !== Folders.INBOX || now.read) return;
	const full = newMailMessage(mail);
	const brief = { ...full, title: "New email", body: `To ${mail.mailboxId}` };
	const recent = Date.now() - PUSH_DETAILS_TTL_MS;
	await pushToDevices(
		env,
		stub,
		mail.mailboxId,
		devices,
		(device) => (scanned && device.seenAt > recent ? full : brief),
		NEW_MAIL_TTL_SECONDS,
	);
}

/** Remind a mailbox's devices of follow-ups that are due. Never throws. */
export async function pushDueFollowUps(
	env: Env,
	stub: DurableObjectStub<MailboxDO>,
	mailboxId: string,
	due: FollowUpItem[],
): Promise<void> {
	const devices = await listDevices(stub);
	if (devices.length === 0) return;
	const [first] = due;
	const brief: PushMessage = {
		title: due.length === 1 ? "Follow-up due" : `${due.length} follow-ups due`,
		body: `In ${mailboxId}`,
		url: "/today",
		tag: `follow-up:${due.length === 1 ? first.thread_id : mailboxId}`,
	};
	const full: PushMessage =
		due.length === 1
			? {
					...brief,
					title: first.reason === "no_reply" ? "No reply yet" : "Follow-up due",
					body: `${oneLine(first.subject ?? "", MAX_SUBJECT) || "(no subject)"}\nIn ${mailboxId}`,
					url: `/inbox?mailbox=${encodeURIComponent(mailboxId)}&email=${encodeURIComponent(first.email_id)}`,
				}
			: brief;
	const recent = Date.now() - PUSH_DETAILS_TTL_MS;
	await pushToDevices(env, stub, mailboxId, devices, (d) => (d.seenAt > recent ? full : brief), NEW_MAIL_TTL_SECONDS);
}

async function listDevices(stub: DurableObjectStub<MailboxDO>): Promise<ListedDevice[]> {
	try {
		return await stub.listPushDevices();
	} catch (e) {
		console.error("push notification failed:", (e as Error).message);
		return [];
	}
}
