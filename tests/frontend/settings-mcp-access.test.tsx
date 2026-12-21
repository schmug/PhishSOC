// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.
//
// "Claude / MCP access" section of the per-mailbox settings page.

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

describe("Settings · Claude / MCP access", () => {
	beforeEach(() => {
		mutateAsync.mockReset();
		mutateAsync.mockResolvedValue(undefined);
	});

	const save = async (user: ReturnType<typeof userEvent.setup>) => {
		await user.click(screen.getByRole("button", { name: /save changes/i }));
		await waitFor(() => expect(mutateAsync).toHaveBeenCalledTimes(1));
		return mutateAsync.mock.calls[0][0].settings;
	};

	it("shows the server default without writing it", async () => {
		mailboxFixture = fixture({}, { default: "draft", ceiling: "full" });
		const user = userEvent.setup();
		renderSettings();
		expect(await screen.findByRole("radio", { name: /^read and draft/i })).toBeChecked();
		expect((await save(user)).mcpAccess).toBeUndefined();
	});

	it("saves a chosen level", async () => {
		mailboxFixture = fixture({ mcpAccess: "read" });
		const user = userEvent.setup();
		renderSettings();
		await user.click(await screen.findByRole("radio", { name: /^no access/i }));
		expect((await save(user)).mcpAccess).toBe("none");
	});

	it("disables levels the server would cap and says why", async () => {
		mailboxFixture = fixture({}, { default: "read", ceiling: "draft" });
		renderSettings();
		expect(await screen.findByRole("radio", { name: /^full access/i })).toBeDisabled();
		expect(screen.getByRole("radio", { name: /^read and draft/i })).toBeEnabled();
		expect(screen.getByTestId("mcp-access-ceiling")).toHaveTextContent(/at most “Read and draft”/);
	});
});
