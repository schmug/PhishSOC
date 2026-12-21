// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.
//
// "Start Claude on new mail" section of the per-mailbox settings page.

import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { Route, Routes } from "react-router";
import type { Mailbox } from "~/types";

const mutateAsync = vi.fn();
const updateMailboxMock = {
	mutateAsync,
	isPending: false,
} as unknown as ReturnType<typeof import("~/queries/mailboxes").useUpdateMailbox>;

let mailboxFixture: Mailbox;

vi.mock("~/queries/mailboxes", () => ({
	useMailbox: () => ({ data: mailboxFixture }),
	useUpdateMailbox: () => updateMailboxMock,
	useLockDownMailbox: () => ({ mutate: vi.fn(), isPending: false, isError: false }),
	useMailboxAcl: () => ({ data: undefined, isLoading: true }),
	useAddAclMember: () => ({ mutateAsync: vi.fn(), isPending: false }),
	useRemoveAclMember: () => ({ mutateAsync: vi.fn(), isPending: false }),
	useTransferAclOwnership: () => ({ mutateAsync: vi.fn(), isPending: false }),
	useAddAclGroup: () => ({ mutateAsync: vi.fn(), isPending: false }),
	useRemoveAclGroup: () => ({ mutateAsync: vi.fn(), isPending: false }),
}));

vi.mock("~/queries/org-settings", () => ({
	useOrgSettings: () => ({ data: { settings: {} }, isLoading: false }),
}));

vi.mock("~/queries/domain-settings", () => ({
	useDomainSettings: () => ({ data: { domain: "example.com", settings: {} }, isLoading: false }),
}));

import SettingsRoute from "~/routes/settings";
import { renderWithProviders } from "./test-utils";

function renderSettings() {
	return renderWithProviders(
		<Routes>
			<Route path="/mailbox/:mailboxId/settings" element={<SettingsRoute />} />
		</Routes>,
		{ initialEntries: ["/mailbox/m1/settings"] },
	);
}

function fixture(settings: Record<string, unknown>, mcp_access?: Mailbox["mcp_access"]): Mailbox {
	return { id: "m1", email: "ops@example.com", name: "Ops", settings, mcp_access } as unknown as Mailbox;
}

describe("Settings · Start Claude on new mail", () => {
	beforeEach(() => {
		mutateAsync.mockReset();
		mutateAsync.mockResolvedValue(undefined);
	});

	const save = async (user: ReturnType<typeof userEvent.setup>) => {
		await user.click(screen.getByRole("button", { name: /save changes/i }));
		await waitFor(() => expect(mutateAsync).toHaveBeenCalledTimes(1));
		return mutateAsync.mock.calls[0][0].settings;
	};

	it("saves an override for this mailbox", async () => {
		mailboxFixture = fixture({});
		const user = userEvent.setup();
		renderSettings();
		await user.click(await screen.findByRole("radio", { name: /start a claude scheduled task/i }));
		await user.type(screen.getByLabelText(/claude trigger secret name/i), "SUPPORT");
		expect((await save(user)).claudeTrigger).toEqual({ enabled: true, secretName: "CLAUDE_TRIGGER_SUPPORT" });
	});

	it("goes back to the wider setting by dropping the key", async () => {
		mailboxFixture = fixture({ claudeTrigger: { enabled: false } });
		const user = userEvent.setup();
		renderSettings();
		expect(await screen.findByRole("radio", { name: /don't start claude/i })).toBeChecked();
		await user.click(screen.getByRole("radio", { name: /use the wider setting/i }));
		expect("claudeTrigger" in (await save(user))).toBe(false);
	});
});
