// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { Route, Routes } from "react-router";

const domainMutateAsync = vi.fn();
const orgMutateAsync = vi.fn();

let domainSettingsFixture: { domain: string; settings: Record<string, unknown> } = {
	domain: "acme.com",
	settings: {},
};
let orgSettingsFixture: { settings: Record<string, unknown> } = { settings: {} };

vi.mock("~/queries/domain-settings", () => ({
	useDomainSettings: () => ({ data: domainSettingsFixture, isLoading: false }),
	useUpdateDomainSettings: () => ({ mutateAsync: domainMutateAsync, isPending: false }),
}));

vi.mock("~/queries/org-settings", () => ({
	useOrgSettings: () => ({ data: orgSettingsFixture, isLoading: false }),
	useUpdateOrgSettings: () => ({ mutateAsync: orgMutateAsync, isPending: false }),
}));

vi.mock("~/queries/text-models", () => ({
	useTextModels: () => ({ models: ["@cf/meta/llama-3.3-70b-instruct-fp8-fast"] }),
}));

// Shell fan-out — see tests/frontend/shell-mocks.ts for why every one of
// these must be stubbed when a route element renders Shell.
vi.mock("~/queries/mailboxes", () => ({
	useMailbox: () => ({ data: undefined }),
	useMailboxes: () => ({ data: [] }),
}));
vi.mock("~/queries/dashboard", () => ({
	useDashboardSummary: () => ({ data: undefined, isLoading: false, isError: false }),
}));
vi.mock("~/queries/domains", () => ({
	useDomainStats: () => ({ data: undefined, isLoading: false, isError: false }),
}));
vi.mock("~/queries/org", () => ({
	useOrgOverview: () => ({ data: undefined, isLoading: false, isError: false }),
}));
vi.mock("~/queries/folders", () => ({
	useFolders: () => ({ data: [] }),
}));

const testClaudeTrigger = vi.fn();
vi.mock("~/services/api", async (original) => {
	const actual = await original<typeof import("~/services/api")>();
	return { ...actual, default: { ...actual.default, testClaudeTrigger: (b: unknown) => testClaudeTrigger(b) } };
});

vi.mock("~/components/SecuritySettingsPanel", () => ({
	SecuritySettingsPanel: () => null,
}));
vi.mock("~/components/HubSettingsPanel", () => ({
	HubSettingsPanel: () => null,
	normalizeHubConfig: () => undefined,
	validateHubConfig: () => null,
}));

import DomainSettingsRoute from "~/routes/domain-settings";
import OrgSettingsRoute from "~/routes/org-settings";
import { renderWithProviders } from "./test-utils";

const group = () => within(screen.getByRole("radiogroup", { name: "Start Claude on new mail" }));
const save = () => screen.getByRole("button", { name: /save changes/i });
const secretInput = () => screen.getByLabelText(/claude trigger secret name/i);

function renderDomainSettings() {
	return renderWithProviders(
		<Routes>
			<Route path="/domains/:domain/settings" element={<DomainSettingsRoute />} />
		</Routes>,
		{ initialEntries: ["/domains/acme.com/settings"] },
	);
}

function renderOrgSettings() {
	return renderWithProviders(
		<Routes>
			<Route path="/settings" element={<OrgSettingsRoute />} />
		</Routes>,
		{ initialEntries: ["/settings"] },
	);
}

async function lastCall(mock: typeof domainMutateAsync): Promise<Record<string, unknown>> {
	await waitFor(() => expect(mock).toHaveBeenCalledTimes(1));
	return mock.mock.calls[0][0] as Record<string, unknown>;
}

describe.each([
	["domain", renderDomainSettings, domainMutateAsync, (s: Record<string, unknown>) => { domainSettingsFixture = { domain: "acme.com", settings: s }; }],
	["org", renderOrgSettings, orgMutateAsync, (s: Record<string, unknown>) => { orgSettingsFixture = { settings: s }; }],
] as const)("%s settings · Start Claude on new mail", (_tier, render, mutate, setFixture) => {
	beforeEach(() => {
		mutate.mockReset();
		mutate.mockResolvedValue(undefined);
		testClaudeTrigger.mockReset();
		setFixture({});
	});

	it("leaves the key out until it is set", async () => {
		const user = userEvent.setup();
		render();
		await user.click(save());
		expect("claudeTrigger" in (await lastCall(mutate))).toBe(false);
	});

	it("turns on with a secret name, options and a test run", async () => {
		const user = userEvent.setup();
		testClaudeTrigger.mockResolvedValue({ ok: true, sessionUrl: "https://claude.ai/code/session_1" });
		render();
		await user.click(group().getByRole("radio", { name: /start a claude scheduled task/i }));
		expect(screen.getByRole("button", { name: /start a test run/i })).toBeDisabled();
		await user.type(secretInput(), "MAIL");
		await user.click(screen.getByRole("radio", { name: /all mail/i }));
		await user.type(screen.getByLabelText(/most claude runs per hour/i), "5");
		await user.click(screen.getByRole("button", { name: /start a test run/i }));
		expect(await screen.findByRole("link", { name: /open the run/i })).toHaveAttribute(
			"href",
			"https://claude.ai/code/session_1",
		);
		expect(testClaudeTrigger).toHaveBeenCalledWith({ secretName: "CLAUDE_TRIGGER_MAIL" });
		await user.click(save());
		expect((await lastCall(mutate)).claudeTrigger).toEqual({
			enabled: true,
			secretName: "CLAUDE_TRIGGER_MAIL",
			mail: "all",
			maxPerHour: 5,
		});
	});

	it("saves an explicit off, and clears a stored block on inherit", async () => {
		const user = userEvent.setup();
		setFixture({ claudeTrigger: { enabled: true, secretName: "CLAUDE_TRIGGER_MAIL" } });
		render();
		await user.click(group().getByRole("radio", { name: /don't start claude/i }));
		await user.click(save());
		expect((await lastCall(mutate)).claudeTrigger).toEqual({ enabled: false });
		mutate.mockClear();
		await user.click(group().getByRole("radio", { name: /use the wider setting|not set/i }));
		await user.click(save());
		expect("claudeTrigger" in (await lastCall(mutate))).toBe(false);
	});

	it("doesn't save an incomplete secret name", async () => {
		const user = userEvent.setup();
		render();
		await user.click(group().getByRole("radio", { name: /start a claude scheduled task/i }));
		await user.click(save());
		expect(mutate).not.toHaveBeenCalled();
	});
});
