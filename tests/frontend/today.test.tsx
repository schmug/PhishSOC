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
	getThread: vi.fn(),
	getMailbox: vi.fn(),
	preflightEmail: vi.fn(),
	replyToEmail: vi.fn(),
	deleteEmail: vi.fn(),
	requestDraft: vi.fn(),
}));
vi.mock("~/services/api", () => ({ default: api, ApiError: class extends Error {} }));
const stepUp = vi.hoisted(() => vi.fn());
vi.mock("~/lib/step-up-confirm", () => ({ requestStepUpConfirmation: stepUp, StepUpNoPasskeyError: class extends Error {} }));
const feedback = { error: vi.fn(), info: vi.fn(), success: vi.fn(), undo: vi.fn() };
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
import { useUIStore } from "~/hooks/useUIStore";
import TodayRoute from "~/routes/today";

const action = (id: number, extra = {}) => ({
	id, mailbox: "a@x.test", at: new Date().toISOString(), actor: "Claude", action: "mark" as const, email_id: `e${id}`,
	thread_id: "t", subject: `S${id}`, detail: "read", can_undo: true, undone: false, ...extra,
});
const incoming = {
	id: "e1", thread_id: "t1", folder_id: "inbox", sender: "dana@y.test", recipient: "a@x.test", subject: "Quote", date: "2026-12-01T00:00:00.000Z",
	body: "<p>What does it cost?</p><blockquote>Older words</blockquote>", security_verdict: '{"action":"allow"}', attachments: [],
};
const draft = {
	id: "d1", thread_id: "t1", folder_id: "draft", sender: "a@x.test", recipient: "dana@y.test", subject: "Re: Quote", date: "2026-12-01T01:00:00.000Z",
	body: "<div>Hey Dana,<br>It is free.</div><br><blockquote>On Monday</blockquote>", in_reply_to: "e1", created_by: "agent", drafted_by: "Support desk", draft_options: null as string | null,
};
const today: TodayResponse = {
	needs_you: [{
		mailbox: "a@x.test", thread_id: "t1", email_id: "e1", subject: "Quote", sender: "dana@y.test", date: "2026-12-01T00:00:00.000Z",
		intent: null, reason: "replied", due_at: null, note: "Wants a price", set_by: "Claude", set_by_agent: true, has_draft: true, has_choice: false, claimed_by: "Support desk",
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
	api.getThread.mockResolvedValue([incoming]);
	api.getMailbox.mockResolvedValue({ id: "a@x.test", email: "a@x.test", name: "Ada" });
	api.preflightEmail.mockResolvedValue({ tier: 0, reasons: [] });
	api.replyToEmail.mockResolvedValue({});
	api.deleteEmail.mockResolvedValue({});
	api.requestDraft.mockResolvedValue({ ok: true });
	stepUp.mockResolvedValue("token");
	useUIStore.getState().closePanel();
});

describe("Today", () => {
	it("opens a conversation in its own mailbox and marks it done", async () => {
		const user = userEvent.setup();
		renderWithProviders(<TodayRoute />);
		expect(await screen.findByText("Claude: Wants a price")).toBeInTheDocument();
		expect(screen.getByText("a@x.test, Support desk is answering")).toBeInTheDocument();
		expect(screen.getByRole("link", { name: /Invoice/ })).toHaveAttribute("href", "/mailbox/a%40x.test/send-requests/r1");
		await user.click(screen.getByRole("button", { name: /Quote/ }));
		await user.click(await screen.findByRole("button", { name: "Show the whole mail" }));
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

describe("a task", () => {
	const openTask = async () => {
		const user = userEvent.setup();
		renderWithProviders(<TodayRoute />);
		await user.click(await screen.findByRole("button", { name: /Quote/ }));
		return user;
	};
	const sent = () => api.replyToEmail.mock.calls[0][2];

	it("shows what they wrote and sends the answer as the person changed it", async () => {
		api.getThread.mockResolvedValue([incoming, draft]);
		const user = await openTask();
		expect(await screen.findByText("What does it cost?")).toBeInTheDocument();
		expect(screen.queryByText(/Older words/)).toBeNull();
		const box = screen.getByLabelText(/Your answer to dana@y.test/);
		expect(box).toHaveValue("Hey Dana,\nIt is free.");
		await user.type(box, " <3");
		expect(screen.getByText("Drafted by Support desk (AI)")).toBeInTheDocument();
		await user.click(screen.getByRole("button", { name: "Approve and send" }));
		await waitFor(() => expect(api.replyToEmail).toHaveBeenCalled());
		expect(api.replyToEmail.mock.calls[0].slice(0, 2)).toEqual(["a@x.test", "e1"]);
		expect(sent()).toMatchObject({ to: "dana@y.test", subject: "Re: Quote", draft_id: "d1", from: { email: "a@x.test", name: "Ada" } });
		expect(sent().html).toContain("It is free. &lt;3</div><br><blockquote>On Monday</blockquote>");
		await waitFor(() => expect(api.deleteEmail).toHaveBeenCalledWith("a@x.test", "d1"));
	});

	it("keeps a half-written answer through a reload, until it is sent", async () => {
		api.getThread.mockResolvedValue([incoming, draft]);
		const user = userEvent.setup();
		const first = renderWithProviders(<TodayRoute />);
		await user.click(await screen.findByRole("button", { name: /Quote/ }));
		await user.type(await screen.findByLabelText(/Your answer to dana@y.test/), " Half");
		await user.type(screen.getByLabelText("Tell the assistant what to change"), "Shorter");
		first.unmount();
		useUIStore.getState().closePanel();

		await openTask();
		expect(await screen.findByLabelText(/Your answer to dana@y.test/)).toHaveValue("Hey Dana,\nIt is free. Half");
		expect(screen.getByLabelText("Tell the assistant what to change")).toHaveValue("Shorter");
		expect(screen.getByText("Drafted by Support desk (AI)")).toBeInTheDocument();
		await user.click(screen.getByRole("button", { name: "Approve and send" }));
		await waitFor(() => expect(api.deleteEmail).toHaveBeenCalled());
		expect(sent().text).toContain("Half");
		expect(sessionStorage.length).toBe(0);
	});

	it("sends nothing until an answer is picked", async () => {
		const options = [{ label: "Give a price", body: "Hey, $5." }, { label: "Say no", body: "Hey, not for sale." }];
		api.getThread.mockResolvedValue([incoming, { ...draft, draft_options: JSON.stringify({ question: "Do you sell it?", options }) }]);
		const user = await openTask();
		expect(await screen.findByText("Do you sell it?")).toBeInTheDocument();
		expect(screen.queryByRole("button", { name: "Approve and send" })).toBeNull();
		await user.click(screen.getByRole("button", { name: "Say no" }));
		await user.click(screen.getByRole("button", { name: "Show the whole mail" }));
		await user.click(screen.getByRole("button", { name: "Back to the answer" }));
		expect(screen.getByText("Drafted by Support desk (AI)")).toBeInTheDocument();
		await user.click(screen.getByRole("button", { name: "Approve and send" }));
		await waitFor(() => expect(sent().text).toContain("not for sale"));
	});

	it("asks for the recipient and a passkey when the check wants both", async () => {
		api.getThread.mockResolvedValue([incoming, draft]);
		api.preflightEmail.mockResolvedValue({ tier: 2, reasons: ["Agent-authored draft"] });
		const user = await openTask();
		const phrase = await screen.findByLabelText('Type "dana@y.test" to confirm', {}, { timeout: 3000 });
		expect(screen.getByText("Drafted by Support desk (AI)")).toBeInTheDocument();
		await user.click(screen.getByRole("button", { name: "Approve and send" }));
		expect(stepUp).not.toHaveBeenCalled();
		await user.type(phrase, "dana@y.test");
		expect(screen.getByText("Drafted by Support desk (AI)")).toBeInTheDocument();
		await user.click(screen.getByRole("button", { name: "Approve and send" }));
		await waitFor(() => expect(api.replyToEmail).toHaveBeenCalled());
		expect(stepUp.mock.calls[0][0]).toMatchObject({ tier: 2, body: sent().html, to: sent().to, subject: sent().subject });
		expect(api.replyToEmail.mock.calls[0][3]).toBe("token");
	});

	it("asks the assistant for a draft, and for a change to it", async () => {
		const user = await openTask();
		api.getThread.mockResolvedValue([incoming, draft]);
		await user.click(await screen.findByRole("button", { name: "Suggest an answer" }));
		expect(api.requestDraft.mock.calls[0].slice(0, 2)).toEqual(["a@x.test", "t1"]);
		await user.type(await screen.findByLabelText("Tell the assistant what to change"), "Shorter");
		await user.click(screen.getByRole("button", { name: "Redraft" }));
		expect(api.requestDraft).toHaveBeenLastCalledWith("a@x.test", "t1", {
			emailId: "e1", instruction: "Shorter", draft: "Hey Dana,\nIt is free.",
		});
	});

	it("offers no answer to flagged mail", async () => {
		api.getThread.mockResolvedValue([{ ...incoming, security_verdict: '{"action":"tag"}' }, draft]);
		await openTask();
		expect(await screen.findByText(/security scan flagged this mail/)).toBeInTheDocument();
		expect(screen.queryByText("What does it cost?")).toBeNull();
		expect(screen.queryByRole("button", { name: "Approve and send" })).toBeNull();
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
