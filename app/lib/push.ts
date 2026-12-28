// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

/** Push notifications on this device. The service worker is `public/sw.js`. */

import { base64url } from "jose";
import { useEffect } from "react";
import { useMe } from "~/queries/me";
import api, { ApiError } from "~/services/api";

/** Who turned push on in this browser. */
const OWNER = "phishsoc-push-owner";
/** When this browser last told the server that its person is still here. */
const SEEN = "phishsoc-push-seen";
const SEEN_EVERY_MS = 24 * 60 * 60 * 1000;

export type PushSupport = "ok" | "blocked" | "needs-home-screen" | "unsupported";

export function pushSupport(): PushSupport {
	if ("serviceWorker" in navigator && "PushManager" in window && "Notification" in window) {
		return Notification.permission === "denied" ? "blocked" : "ok";
	}
	// iPhone and iPad have push only for an app on the Home Screen.
	return /iPhone|iPad|iPod/.test(navigator.userAgent) || (navigator.platform === "MacIntel" && navigator.maxTouchPoints > 1)
		? "needs-home-screen"
		: "unsupported";
}

/** This device's push address, or null when it has none. */
export async function currentPushEndpoint(): Promise<string | null> {
	if (pushSupport() !== "ok") return null;
	const registration = await navigator.serviceWorker.getRegistration("/");
	return (await registration?.pushManager.getSubscription())?.endpoint ?? null;
}

/** Drop this device's subscription, for every mailbox. */
async function forgetPush(): Promise<void> {
	const registration = await navigator.serviceWorker.getRegistration("/");
	await (await registration?.pushManager?.getSubscription())?.unsubscribe();
}

/** Stop one person's notifications when someone else signs in on the same browser. */
export function useForgetOtherPersonsPush(): void {
	const email = useMe().data?.email;
	useEffect(() => {
		const owner = localStorage.getItem(OWNER);
		if (!email || !owner || owner === email || !("serviceWorker" in navigator)) return;
		forgetPush().then(
			() => localStorage.removeItem(OWNER),
			() => {},
		);
	}, [email]);
}

/**
 * Once a day, tell every mailbox that this device is in use. The server leaves
 * the sender and subject out after 7 days without that, and drops the device
 * after 90.
 */
export function useKeepPushAlive(mailboxIds: string[] | undefined): void {
	const email = useMe().data?.email;
	const ids = mailboxIds?.join("\n");
	useEffect(() => {
		if (!email || !ids || localStorage.getItem(OWNER) !== email) return;
		if (Date.now() - Number(localStorage.getItem(SEEN) ?? 0) < SEEN_EVERY_MS) return;
		currentPushEndpoint()
			.then((endpoint) => {
				if (!endpoint) return;
				localStorage.setItem(SEEN, String(Date.now()));
				for (const id of ids.split("\n")) api.pushSeen(id, endpoint).catch(() => {});
			})
			.catch(() => {});
	}, [email, ids]);
}

/**
 * Turn push on for one mailbox, or change whether it includes new mail. The
 * device gets a first notification, which also finds a dead push address,
 * unless `quiet`. Returns this device's push address.
 */
export async function enablePush(
	mailboxId: string,
	publicKey: string,
	options: { newMail: boolean; quiet?: boolean },
): Promise<string | null> {
	let subscription = await subscribeToPush(publicKey);
	try {
		await api.enablePush(mailboxId, subscription, options);
	} catch (e) {
		if (!(e instanceof ApiError) || e.status !== 410) throw e;
		await forgetPush();
		subscription = await subscribeToPush(publicKey);
		await api.enablePush(mailboxId, subscription, options);
	}
	localStorage.setItem(OWNER, (await api.getMe()).email);
	return subscription.endpoint ?? null;
}

/** Turn on everything for many mailboxes, with one first notification. */
export async function enablePushForAll(
	mailboxIds: string[],
	publicKey: string,
): Promise<{ endpoint: string | null; failed: string[] }> {
	const [first, ...rest] = mailboxIds;
	const endpoint = await enablePush(first, publicKey, { newMail: true });
	const subscription = await subscribeToPush(publicKey);
	const results = await Promise.allSettled(
		rest.map((id) => api.enablePush(id, subscription, { newMail: true, quiet: true })),
	);
	return { endpoint, failed: rest.filter((_, i) => results[i].status === "rejected") };
}

/** Ask for permission and subscribe this device. Call it from a click: iOS requires one. */
async function subscribeToPush(publicKey: string): Promise<PushSubscriptionJSON> {
	if ((await Notification.requestPermission()) !== "granted") {
		throw new Error("Notifications weren't allowed. Allow them for this site in your browser settings.");
	}
	await navigator.serviceWorker.register("/sw.js", { scope: "/" });
	const { pushManager } = await navigator.serviceWorker.ready;
	const options = { userVisibleOnly: true, applicationServerKey: base64url.decode(publicKey) as BufferSource };
	try {
		return (await pushManager.subscribe(options)).toJSON();
	} catch (e) {
		// An old subscription made with another key blocks a new one.
		const old = await pushManager.getSubscription();
		if (!old) throw e;
		await old.unsubscribe();
		return (await pushManager.subscribe(options)).toJSON();
	}
}
