// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

import { useMutation } from "@tanstack/react-query";
import { act, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { renderWithProviders } from "./test-utils";

const getVersion = vi.hoisted(() => vi.fn());
vi.mock("~/services/api", () => ({ default: { getVersion } }));

import UpdateStrip from "~/components/phishsoc/UpdateStrip";

const page = window as { __reactRouterManifest?: { version: string } };
const comeBack = () => act(async () => void window.dispatchEvent(new Event("visibilitychange")));
const prompt = () => screen.queryByRole("button", { name: /New version ready/ });

beforeEach(() => {
	vi.stubEnv("DEV", false);
	page.__reactRouterManifest = { version: "old" };
	getVersion.mockReset().mockResolvedValue({ version: "old" });
});
afterEach(() => {
	vi.unstubAllEnvs();
	delete page.__reactRouterManifest;
});

it("shows up when the app comes back to the front after a deploy", async () => {
	renderWithProviders(<UpdateStrip />);
	await waitFor(() => expect(getVersion).toHaveBeenCalledTimes(1));
	expect(prompt()).toBeNull();

	getVersion.mockResolvedValue({ version: "new" });
	await comeBack();
	await waitFor(() => expect(prompt()).toBeEnabled());
});

it("stays away when the check fails or the page doesn't know its version", async () => {
	getVersion.mockRejectedValue(new Error("signed out"));
	const { unmount } = renderWithProviders(<UpdateStrip />);
	await waitFor(() => expect(getVersion).toHaveBeenCalled());
	expect(prompt()).toBeNull();
	unmount();

	delete page.__reactRouterManifest;
	getVersion.mockResolvedValue({ version: "new" });
	const { queryClient } = renderWithProviders(<UpdateStrip />);
	await waitFor(() => expect(queryClient.getQueryData(["version"])).toBeDefined());
	expect(prompt()).toBeNull();
});

it("waits for a send that is still on its way", async () => {
	getVersion.mockResolvedValue({ version: "new" });
	let finish = () => {};
	function Send() {
		const send = useMutation({ mutationFn: () => new Promise<void>((r) => { finish = r; }) });
		return <button type="button" onClick={() => send.mutate()}>Send</button>;
	}
	renderWithProviders(<><Send /><UpdateStrip /></>);
	await waitFor(() => expect(prompt()).toBeEnabled());
	await userEvent.click(screen.getByRole("button", { name: "Send" }));
	await waitFor(() => expect(prompt()).toBeDisabled());
	await act(async () => finish());
	await waitFor(() => expect(prompt()).toBeEnabled());
});
