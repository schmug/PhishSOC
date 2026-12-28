// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

// Shows push notifications, nothing else. It has no fetch handler and caches
// nothing: mail must never be stored on the device, and a cached page would
// get around the sign-in.

self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", (event) => event.waitUntil(self.clients.claim()));

self.addEventListener("push", (event) => {
	let message = {};
	try {
		message = event.data.json();
	} catch {
		// Browsers need every push to show something.
	}
	event.waitUntil(
		self.registration.showNotification(message.title || "PhishSOC", {
			body: message.body || "Open PhishSOC to see what is waiting.",
			tag: message.tag,
			icon: "/icon-192.png",
			data: { url: message.url || "/" },
		}),
	);
});

self.addEventListener("notificationclick", (event) => {
	event.notification.close();
	const url = new URL(event.notification.data.url, self.location.origin);
	if (url.origin !== self.location.origin) return;
	event.waitUntil(self.clients.openWindow(url.href));
});
