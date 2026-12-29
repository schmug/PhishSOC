// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, renderHook } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { Email } from "~/types";

const moveEmail = vi.fn();
const getThread = vi.fn();
vi.mock("~/services/api", () => ({ default: { moveEmail, getThread } }));
const feedback = { error: vi.fn(), undo: vi.fn() };
vi.mock("~/lib/feedback", () => ({ useFeedback: () => feedback }));

const { canTrash, useMoveConversation } = await import("~/hooks/useMoveConversation");

const email = { id: "e3", thread_id: "t1", thread_count: 3, folder_id: "inbox" } as Email;

function setup() {
	const qc = new QueryClient();
	const key = ["emails", "m1", { folder: "inbox" }];
	qc.setQueryData(key, { emails: [email, { id: "other" }], totalCount: 2 });
	const { result } = renderHook(() => useMoveConversation(), {
		wrapper: ({ children }) => <QueryClientProvider client={qc}>{children}</QueryClientProvider>,
	});
	const move = () =>
		act(() => result.current({ mailboxId: "m1", email, from: "inbox", to: "trash", done: "Moved" }));
	const rows = () => (qc.getQueryData(key) as { emails: Email[] }).emails.map((e) => e.id);
	return { move, rows };
}

describe("useMoveConversation", () => {
	beforeEach(() => {
		vi.clearAllMocks();
		moveEmail.mockResolvedValue(undefined);
		getThread.mockResolvedValue([
			email,
			{ id: "e2", folder_id: "sent" },
			{ id: "e1", folder_id: "inbox" },
		]);
	});

	it("moves the messages in that folder, and leaves the sent ones", async () => {
		const { move, rows } = setup();
		await move();
		expect(moveEmail.mock.calls).toEqual([
			["m1", "e3", "trash"],
			["m1", "e1", "trash"],
		]);
		expect(rows()).toEqual(["other"]);
	});

	it("Undo puts the same messages back", async () => {
		const { move } = setup();
		await move();
		moveEmail.mockClear();
		const [title, undo] = feedback.undo.mock.calls[0];
		expect(title).toBe("Moved");
		await act(async () => undo());
		expect(moveEmail.mock.calls).toEqual([
			["m1", "e3", "inbox"],
			["m1", "e1", "inbox"],
		]);
	});

	it("says so when the move fails, and offers no Undo", async () => {
		moveEmail.mockRejectedValue(new Error("down"));
		const { move } = setup();
		await move();
		expect(feedback.error).toHaveBeenCalled();
		expect(feedback.undo).not.toHaveBeenCalled();
	});

	it("only Trash and Drafts delete for good", () => {
		expect(["inbox", "archive", "spam", "quarantine", "sent"].every(canTrash)).toBe(true);
		expect(["trash", "draft"].some(canTrash)).toBe(false);
	});
});
