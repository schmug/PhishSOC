// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { TodayResponse } from "shared/follow-up";
import { renderWithProviders } from "./test-utils";

const api = vi.hoisted(() => ({
	getToday: vi.fn(),
	getFollowUp: vi.fn(),
	setFollowUp: vi.fn(),
	clearClaim: vi.fn(),
	undoAgentAction: vi.fn(),
}));
vi.mock("~/services/api", () => ({ default: api }));
const feedback = { error: vi.fn(), info: vi.fn(), success: vi.fn() };
vi.mock("~/lib/feedback", () => ({ useFeedback: () => feedback }));
vi.mock("~/components/phishsoc/Shell", () => ({
	default: ({ children }: { children: React.ReactNode }) => <>{children}</>,
}));
vi.mock("~/components/EmailPanel", () => ({
	default: ({ emailId, mailboxId }: { emailId: string; mailboxId?: string }) => (
		<div data-testid="email-panel">{`${mailboxId}|${emailId}`}</div>
	),
}));
vi.mock("~/components/ComposePanel", () => ({ default: () => null }));

import FollowUpButton from "~/components/FollowUpButton";
import { actionText, groupActions, reminderChoices } from "~/lib/follow-up";
import TodayRoute from "~/routes/today";

const action = (id: number, extra = {}) => ({
	id, mailbox: "a@x.test", at: new Date().toISOString(), actor: "Claude", action: "mark" as const, email_id: `e${id}`,
	thread_id: "t", subject: `S${id}`, detail: "read", can_undo: true, undone: false, ...extra,
});
const today: TodayResponse = {
	needs_you: [{
		mailbox: "a@x.test", thread_id: "t1", email_id: "e1", subject: "Quote", sender: "dana@y.test", date: "2026-12-01T00:00:00.000Z",
		intent: null, reason: "replied", due_at: null, note: "Wants a price", set_by: "Claude", set_by_agent: true, has_draft: true, claimed_by: "Support desk",
	}],
	later: [],
	approvals: [{ mailbox: "a@x.test", id: "r1", subject: "Invoice", to: ["c@y.test"], created_at: 1 }],
	unread: 4,
	actions: [action(1), action(2), action(3, { action: "move", detail: "archive" })],
	failed: [],
};

beforeEach(() => {
	vi.clearAllMocks();
	api.getToday.mockResolvedValue(today);
	api.getFollowUp.mockResolvedValue({ followUp: null });
	api.setFollowUp.mockResolvedValue({ ok: true });
	api.undoAgentAction.mockResolvedValue({ ok: true });
});

describe("Today", () => {
	it("opens a conversation in its own mailbox and marks it done", async () => {
		const user = userEvent.setup();
		renderWithProviders(<TodayRoute />);
		expect(await screen.findByText("Claude: Wants a price")).toBeInTheDocument();
		expect(screen.getByText("a@x.test, Support desk is answering")).toBeInTheDocument();
		expect(screen.getByRole("link", { name: /Invoice/ })).toHaveAttribute("href", "/mailbox/a%40x.test/send-requests/r1");
		await user.click(screen.getByRole("button", { name: /Quote/ }));
		expect(screen.getByTestId("email-panel")).toHaveTextContent("a@x.test|e1");
		await user.click(screen.getByRole("button", { name: "Done" }));
		expect(api.setFollowUp).toHaveBeenCalledWith("a@x.test", "t1", { state: "done" });
	});

	it("says what a new sender wants", async () => {
		api.getToday.mockResolvedValue({
			...today,
			needs_you: [{ ...today.needs_you[0], reason: "asked", intent: "key_request", set_by: null, set_by_agent: false, note: "" }],
		});
		renderWithProviders(<TodayRoute />);
		expect(await screen.findByText("Wants a key")).toBeInTheDocument();
	});

	it("undoes a group of agent actions together", async () => {
		const user = userEvent.setup();
		renderWithProviders(<TodayRoute />);
		const line = (await screen.findByText("Marked read: 2 emails")).closest("li") as HTMLElement;
		await user.click(within(line).getByRole("button", { name: "Undo" }));
		await waitFor(() => expect(api.undoAgentAction.mock.calls).toEqual([["a@x.test", 1], ["a@x.test", 2]]));
	});

	it("says so when there is nothing to do, and when it can't load", async () => {
		api.getToday.mockResolvedValue({ ...today, needs_you: [], approvals: [], actions: [] });
		const { unmount } = renderWithProviders(<TodayRoute />);
		expect(await screen.findByText("Nothing needs you")).toBeInTheDocument();
		unmount();
		api.getToday.mockRejectedValue(new Error("down"));
		renderWithProviders(<TodayRoute />);
		expect(await screen.findByText(/Couldn't load Today/)).toBeInTheDocument();
		expect(screen.queryByText("Nothing needs you")).toBeNull();
	});
});

describe("the follow-up menu", () => {
	it("sets a reminder that only counts without a reply", async () => {
		const user = userEvent.setup();
		renderWithProviders(<FollowUpButton mailboxId="a@x.test" threadId="t1" />);
		await user.click(screen.getByRole("button", { name: "Follow up" }));
		await user.type(await screen.findByLabelText("Note"), "Chase");
		await user.click(screen.getByLabelText("Only if they haven't replied"));
		await user.click(screen.getByRole("button", { name: /Tomorrow/ }));
		const [, , input] = api.setFollowUp.mock.calls[0];
		expect(input).toMatchObject({ state: "waiting", note: "Chase" });
		expect(new Date(input.dueAt).getHours()).toBe(9);
		await waitFor(() => expect(screen.queryByLabelText("Note")).toBeNull());
	});
});

describe("a conversation an agent is answering", () => {
	it("says which agent, and lets the person free it", async () => {
		api.getFollowUp.mockResolvedValue({ followUp: null, claim: { agent: "Support desk", expires_at: new Date().toISOString() } });
		api.clearClaim.mockResolvedValue({ ok: true });
		const user = userEvent.setup();
		renderWithProviders(<FollowUpButton mailboxId="a@x.test" threadId="t" />);
		await user.click(screen.getByRole("button", { name: "Follow up" }));
		expect(await screen.findByText(/Support desk is answering, until today/)).toBeInTheDocument();
		await user.click(screen.getByRole("button", { name: "Free it" }));
		expect(api.clearClaim).toHaveBeenCalledWith("a@x.test", "t");
	});
});

describe("texts and times", () => {
	it("Next Monday is always a later Monday", () => {
		for (let d = 1; d <= 7; d++) {
			const now = new Date(2026, 11, d, 10);
			const at = reminderChoices(now).find((c) => c.label === "Next Monday")?.at as Date;
			expect(at.getDay()).toBe(1);
			expect(at.getTime()).toBeGreaterThan(now.getTime());
		}
		expect(reminderChoices(new Date(2026, 11, 1, 22)).map((c) => c.label)).not.toContain("In 3 hours");
	});

	it("groups only neighbours that say the same", () => {
		const groups = groupActions(today.actions);
		expect(groups.map((g) => g.length)).toEqual([2, 1]);
		expect(actionText(groups[1])).toBe("Moved to Archive: S3");
	});
});
