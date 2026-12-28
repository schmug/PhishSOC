// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

/** Push notifications on this device. The service worker is `public/sw.js`. */

import { base64url } from "jose";
import { useEffect } from "react";
import { useMe } from "~/queries/me";
import api, { ApiError } from "~/services/api";

/** Who turned push on in this browser. */
const OWNER = "phishsoc-push-owner";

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

/** Turn push on for one mailbox. Returns this device's push address. */
export async function enablePush(mailboxId: string, publicKey: string): Promise<string | null> {
	let subscription = await subscribeToPush(publicKey);
	try {
		await api.enablePush(mailboxId, subscription);
	} catch (e) {
		if (!(e instanceof ApiError) || e.status !== 410) throw e;
		await forgetPush();
		subscription = await subscribeToPush(publicKey);
		await api.enablePush(mailboxId, subscription);
	}
	localStorage.setItem(OWNER, (await api.getMe()).email);
	return subscription.endpoint ?? null;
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
