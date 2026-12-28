// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

import { waitFor } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";

const api = vi.hoisted(() => ({ enablePush: vi.fn(), getMe: vi.fn() }));
vi.mock("~/services/api", async (orig) => ({
	...(await orig<typeof import("~/services/api")>()),
	default: api,
}));

import { enablePush, useForgetOtherPersonsPush } from "~/lib/push";
import { ApiError } from "~/services/api";
import { renderWithProviders } from "./test-utils";

let current: string | null;
let made: number;
const unsubscribe = vi.fn(async () => {
	current = null;
	return true;
});
const subscription = () => ({ endpoint: current, unsubscribe, toJSON: () => ({ endpoint: current }) });
const registration = {
	pushManager: {
		getSubscription: async () => (current ? subscription() : null),
		// Like a browser: the same key gives back the subscription it has.
		subscribe: async () => {
			current ??= `https://fcm.googleapis.com/${++made}`;
			return subscription();
		},
	},
};

beforeEach(() => {
	vi.clearAllMocks();
	current = null;
	made = 0;
	api.getMe.mockResolvedValue({ email: "a@x.org" });
	vi.stubGlobal("Notification", { permission: "granted", requestPermission: async () => "granted" });
	vi.stubGlobal("PushManager", class {});
	Object.defineProperty(navigator, "serviceWorker", {
		configurable: true,
		value: { register: async () => registration, ready: Promise.resolve(registration), getRegistration: async () => registration },
	});
});
afterEach(() => {
	vi.unstubAllGlobals();
	Reflect.deleteProperty(navigator, "serviceWorker");
	localStorage.clear();
});

it("replaces a dead subscription and tries once more", async () => {
	api.enablePush.mockRejectedValueOnce(new ApiError(410, { error: "expired" })).mockResolvedValueOnce({});
	expect(await enablePush("m@x.org", "AAAA")).toBe("https://fcm.googleapis.com/2");
	expect(api.enablePush).toHaveBeenLastCalledWith("m@x.org", { endpoint: "https://fcm.googleapis.com/2" });
});

it("drops the subscription when someone else signs in, and keeps it for the same person", async () => {
	function Probe() {
		useForgetOtherPersonsPush();
		return null;
	}
	api.enablePush.mockResolvedValue({});
	await enablePush("m@x.org", "AAAA");
	const first = renderWithProviders(<Probe />);
	await waitFor(() => expect(api.getMe).toHaveBeenCalledTimes(2));
	await new Promise((r) => setTimeout(r, 20));
	expect(unsubscribe).not.toHaveBeenCalled();
	first.unmount();

	api.getMe.mockResolvedValue({ email: "b@x.org" });
	renderWithProviders(<Probe />);
	await waitFor(() => expect(unsubscribe).toHaveBeenCalledOnce());
});
