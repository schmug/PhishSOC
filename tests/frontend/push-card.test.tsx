// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";

const mocks = vi.hoisted(() => ({
	push: {
		pushSupport: vi.fn(() => "ok"),
		currentPushEndpoint: vi.fn(async (): Promise<string | null> => null),
		enablePush: vi.fn(async () => "https://fcm.googleapis.com/x"),
	},
	api: { getPush: vi.fn(), disablePush: vi.fn(async () => ({})) },
}));
vi.mock("~/lib/push", () => mocks.push);
vi.mock("~/services/api", async (orig) => ({
	...(await orig<typeof import("~/services/api")>()),
	default: mocks.api,
}));

import { PushCard } from "~/components/PushCard";
import { renderWithProviders } from "./test-utils";

beforeEach(() => {
	vi.clearAllMocks();
	mocks.push.pushSupport.mockReturnValue("ok");
	mocks.api.getPush.mockResolvedValue({ publicKey: "k", endpoints: [] });
});

describe("PushCard", () => {
	it("turns this device on, then off", async () => {
		const user = userEvent.setup();
		renderWithProviders(<PushCard mailboxId="press@example.com" />);
		const on = await screen.findByRole("button", { name: "Turn on" });
		mocks.api.getPush.mockResolvedValue({ publicKey: "k", endpoints: ["https://fcm.googleapis.com/x"] });
		await user.click(on);
		expect(mocks.push.enablePush).toHaveBeenCalledWith("press@example.com", "k");
		await user.click(await screen.findByRole("button", { name: "Turn off" }));
		await waitFor(() =>
			expect(mocks.api.disablePush).toHaveBeenCalledWith("press@example.com", "https://fcm.googleapis.com/x"),
		);
	});

	it("tells an iPhone in the browser to use the Home Screen", async () => {
		mocks.push.pushSupport.mockReturnValue("needs-home-screen");
		renderWithProviders(<PushCard mailboxId="press@example.com" />);
		expect(await screen.findByText(/Add to Home Screen/)).toBeInTheDocument();
		expect(screen.queryByRole("button")).not.toBeInTheDocument();
	});
});
