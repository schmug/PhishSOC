// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

import { act, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Route, Routes } from "react-router";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { Email } from "~/types";
import { renderWithProviders } from "./test-utils";

const feedback = { error: vi.fn(), info: vi.fn(), success: vi.fn(), undo: vi.fn() };
vi.mock("~/lib/feedback", () => ({ useFeedback: () => feedback }));
const saveDraft = vi.fn();
vi.mock("~/queries/emails", () => ({
	useSendEmail: () => ({ mutateAsync: vi.fn().mockResolvedValue(undefined) }),
	useSaveDraft: () => ({ mutateAsync: saveDraft }),
	useReplyToEmail: () => ({ mutateAsync: vi.fn().mockResolvedValue(undefined) }),
	useForwardEmail: () => ({ mutateAsync: vi.fn() }),
	useDeleteEmail: () => ({ mutate: vi.fn() }),
}));
vi.mock("~/queries/mailboxes", () => ({
	useMailbox: () => ({ data: { id: "m1", email: "me@x.test", name: "Me", settings: {} } }),
}));
vi.mock("~/services/api", async (orig) => ({
	...(await orig<typeof import("~/services/api")>()),
	default: { preflightEmail: vi.fn().mockResolvedValue({ tier: 0, reasons: [] }) },
}));
vi.mock("~/components/RichTextEditor", () => ({
	default: ({ value, onChange }: { value: string; onChange: (v: string) => void }) => (
		<textarea aria-label="Body" value={value} onChange={(e) => onChange(e.target.value)} />
	),
}));

import ComposePanel from "~/components/ComposePanel";
import { useUIStore } from "~/hooks/useUIStore";

const mail = (id: string, action = "allow") =>
	({
		id,
		subject: `Subject ${id}`,
		sender: `${id}@ext.test`,
		recipient: "me@x.test",
		date: "2026-12-01T10:00:00Z",
		body: "<p>Original</p>",
		security_verdict: JSON.stringify({
			action,
			score: 1,
			explanation: "",
			auth: {},
			classification: { label: "safe", confidence: 1, reasoning: "" },
			signals: [],
		}),
	}) as unknown as Email;

function Pane() {
	const isComposing = useUIStore((s) => s.isComposing);
	return isComposing ? <ComposePanel /> : <p>closed</p>;
}
const reply = (m: Email) =>
	act(() => {
		useUIStore.getState().selectEmail(m.id);
		useUIStore.getState().startCompose({ mode: "reply", originalEmail: m });
	});
const body = () => screen.getByLabelText("Body") as HTMLTextAreaElement;

describe("unsent text", () => {
	beforeEach(() => {
		vi.clearAllMocks();
		saveDraft.mockResolvedValue({ id: "d1" });
		useUIStore.getState().closePanel();
		renderWithProviders(
			<Routes>
				<Route path="/mailbox/:mailboxId" element={<Pane />} />
			</Routes>,
			{ initialEntries: ["/mailbox/m1"] },
		);
	});

	it("comes back after another message is opened, and stays with its own message", async () => {
		const user = userEvent.setup();
		reply(mail("a"));
		await user.type(body(), "Thanks!");
		act(() => useUIStore.getState().selectEmail("b"));
		expect(feedback.info).toHaveBeenCalledWith(expect.stringMatching(/kept/));

		reply(mail("b"));
		expect(body().value).not.toContain("Thanks!");
		act(() => useUIStore.getState().closeCompose());

		reply(mail("a"));
		await waitFor(() => expect(body().value).toContain("Thanks!"));
	});

	it("moving straight from one reply to another files each under its own message", async () => {
		const user = userEvent.setup();
		reply(mail("a"));
		await user.type(body(), "For A");
		reply(mail("b"));
		await waitFor(() => expect(body().value).not.toContain("For A"));
		reply(mail("a"));
		await waitFor(() => expect(body().value).toContain("For A"));
	});

	it("says nothing when nothing was typed", () => {
		reply(mail("a"));
		act(() => useUIStore.getState().closeCompose());
		expect(feedback.info).not.toHaveBeenCalled();
		expect(sessionStorage).toHaveLength(0);
	});

	it("Discard drops the text, and Undo brings it back", async () => {
		const user = userEvent.setup();
		reply(mail("a"));
		await user.type(body(), "Oops");
		await user.click(screen.getByRole("button", { name: "Discard" }));
		expect(screen.getByText("closed")).toBeInTheDocument();
		expect(sessionStorage).toHaveLength(0);

		act(() => feedback.undo.mock.calls[0][1]());
		await waitFor(() => expect(body().value).toContain("Oops"));
	});

	it("a sent message leaves nothing behind", async () => {
		const user = userEvent.setup();
		reply(mail("a"));
		await user.type(body(), "Sent text");
		await user.click(screen.getByTestId("send-button-tier0"));
		await screen.findByText("closed");
		expect(sessionStorage).toHaveLength(0);
		expect(feedback.info).not.toHaveBeenCalledWith(expect.stringMatching(/kept/));
	});

	it("saving twice updates one draft instead of making two", async () => {
		const user = userEvent.setup();
		reply(mail("a"));
		await user.type(body(), "One");
		await user.click(screen.getByRole("button", { name: /save as draft/i }));
		await waitFor(() => expect(feedback.success).toHaveBeenCalledTimes(1));
		await user.type(body(), "Two");
		await user.click(screen.getByRole("button", { name: /save as draft/i }));
		await waitFor(() => expect(saveDraft).toHaveBeenCalledTimes(2));
		expect(saveDraft.mock.calls[1][0].draft.draft_id).toBe("d1");
	});

	it("warns before answering flagged mail only", () => {
		reply(mail("a"));
		expect(screen.queryByRole("note")).toBeNull();
		act(() => useUIStore.getState().closeCompose());
		reply(mail("bad", "quarantine"));
		expect(screen.getByRole("note")).toHaveTextContent(/answering flagged mail/i);
	});
});
