// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.
//
// "Claude / MCP access" section of the mailbox, domain and org settings pages.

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

const saveOrg = vi.fn();
const saveDomain = vi.fn();

let mailboxFixture: Mailbox;
let orgFixture: Record<string, unknown> = { settings: {} };
let domainFixture: Record<string, unknown> = { domain: "example.com", settings: {} };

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
	useOrgSettings: () => ({ data: orgFixture, isLoading: false }),
	useUpdateOrgSettings: () => ({ mutateAsync: saveOrg, isPending: false }),
}));

vi.mock("~/queries/domain-settings", () => ({
	useDomainSettings: () => ({ data: domainFixture, isLoading: false }),
	useUpdateDomainSettings: () => ({ mutateAsync: saveDomain, isPending: false }),
}));

vi.mock("~/components/phishsoc/Shell", () => ({
	default: ({ children }: { children: React.ReactNode }) => <>{children}</>,
}));

import SettingsRoute from "~/routes/settings";
import DomainSettingsRoute from "~/routes/domain-settings";
import OrgSettingsRoute from "~/routes/org-settings";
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
		for (const fn of [saveOrg, saveDomain]) fn.mockReset().mockResolvedValue(undefined);
		orgFixture = { settings: {} };
		domainFixture = { domain: "example.com", settings: {} };
	});

	const save = async (user: ReturnType<typeof userEvent.setup>) => {
		await user.click(screen.getByRole("button", { name: /save changes/i }));
		await waitFor(() => expect(mutateAsync).toHaveBeenCalledTimes(1));
		return mutateAsync.mock.calls[0][0].settings;
	};

	it("inherits the server default, and saves null for inherit", async () => {
		mailboxFixture = fixture({}, { default: "draft", ceiling: "full" });
		const user = userEvent.setup();
		renderSettings();
		const inherit = await screen.findByRole("radio", { name: /^use the (domain or )?org level/i });
		expect(inherit).toBeChecked();
		expect(inherit).toHaveAccessibleName(/“Read and draft”, the default/);
		expect((await save(user)).mcpAccess).toBeNull();
	});

	it("shows the domain level ahead of the org level", async () => {
		orgFixture = { settings: { mcpAccess: "full" } };
		domainFixture = { domain: "example.com", settings: { mcpAccess: "organize" } };
		mailboxFixture = fixture({});
		renderSettings();
		expect(await screen.findByRole("radio", { name: /^use the (domain or )?org level/i })).toHaveAccessibleName(
			/“Read, draft and organize”, set on the domain/,
		);
	});

	it("goes back from an override to inherit", async () => {
		mailboxFixture = fixture({ mcpAccess: "organize" });
		const user = userEvent.setup();
		renderSettings();
		expect(await screen.findByRole("radio", { name: /^read, draft and organize/i })).toBeChecked();
		await user.click(screen.getByRole("radio", { name: /^use the (domain or )?org level/i }));
		expect((await save(user)).mcpAccess).toBeNull();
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

	it("saves a domain level and shows what the org sets", async () => {
		orgFixture = { settings: { mcpAccess: "none" } };
		domainFixture = { domain: "example.com", settings: {}, mcp_access: { ceiling: "full" } };
		const user = userEvent.setup();
		renderWithProviders(
			<Routes>
				<Route path="/domains/:domain/settings" element={<DomainSettingsRoute />} />
			</Routes>,
			{ initialEntries: ["/domains/example.com/settings"] },
		);
		expect(await screen.findByRole("radio", { name: /^use the (domain or )?org level/i })).toHaveAccessibleName(
			/“No access”, set for the whole org/,
		);
		await user.click(screen.getByRole("radio", { name: /^read and draft/i }));
		await user.click(screen.getByRole("button", { name: /save changes/i }));
		await waitFor(() => expect(saveDomain).toHaveBeenCalledTimes(1));
		expect(saveDomain.mock.calls[0][0].mcpAccess).toBe("draft");
	});

	it("saves an org level and names the domains MCP is limited to", async () => {
		orgFixture = { settings: {}, mcp_access: { ceiling: "full", domains: ["example.com"] } };
		const user = userEvent.setup();
		renderWithProviders(
			<Routes>
				<Route path="/settings" element={<OrgSettingsRoute />} />
			</Routes>,
			{ initialEntries: ["/settings"] },
		);
		expect(await screen.findByTestId("mcp-access-domains")).toHaveTextContent("example.com");
		await user.click(screen.getByRole("radio", { name: /^no access/i }));
		await user.click(screen.getByRole("button", { name: /save changes/i }));
		await waitFor(() => expect(saveOrg).toHaveBeenCalledTimes(1));
		expect(saveOrg.mock.calls[0][0].mcpAccess).toBe("none");
	});
});
