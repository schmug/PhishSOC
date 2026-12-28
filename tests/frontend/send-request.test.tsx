// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

/** The approval page for mail an MCP client asked to send (#790). */

import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Route, Routes } from "react-router";
import { beforeEach, describe, expect, it, vi } from "vitest";

const mocks = vi.hoisted(() => ({
	stepUp: vi.fn(async (_payload: unknown) => "token"),
	api: {
		getSendRequest: vi.fn(),
		approveSendRequest: vi.fn(async () => ({})),
		denySendRequest: vi.fn(async () => ({})),
		editSendRequest: vi.fn(async () => ({ draftId: "d1" })),
	},
}));
vi.mock("~/services/api", async (orig) => ({
	...(await orig<typeof import("~/services/api")>()),
	default: mocks.api,
}));
vi.mock("~/lib/step-up-confirm", async (orig) => ({
	...(await orig<typeof import("~/lib/step-up-confirm")>()),
	requestStepUpConfirmation: mocks.stepUp,
}));

import SendRequestRoute from "~/routes/send-request";
import { ApiError } from "~/services/api";
import { renderWithProviders } from "./test-utils";

const REQUEST = {
	id: "r1",
	status: "pending",
	to: ["creator@else.org"],
	cc: "friend@else.org",
	bcc: null,
	subject: "Hello",
	attachments: [],
	requestedBy: null,
	createdAt: 1_800_000_000_000,
	expiresAt: 1_800_259_200_000,
	decidedBy: null,
	decidedAt: null,
	denyReason: null,
	error: null,
	body: "<p>Hi, I made a game.</p>",
	text: "Hi, I made a game.",
	links: ["https://store.example.com/app"],
	risk: { tier: 1, reasons: ["External recipient"] },
};

function open(over: Record<string, unknown> = {}) {
	mocks.api.getSendRequest.mockResolvedValue({ request: { ...REQUEST, ...over } });
	renderWithProviders(
		<Routes>
			<Route path="/mailbox/:mailboxId/send-requests/:requestId" element={<SendRequestRoute />} />
			<Route path="*" element={<div>elsewhere</div>} />
		</Routes>,
		{ initialEntries: ["/mailbox/press@example.com/send-requests/r1"] },
	);
	return userEvent.setup();
}

beforeEach(() => vi.clearAllMocks());

describe("send request page", () => {
	it("shows the whole message and approves the stored values with a step-up", async () => {
		const user = open();
		expect(await screen.findByText("creator@else.org")).toBeInTheDocument();
		expect(screen.getByText("friend@else.org")).toBeInTheDocument();
		expect(screen.getByText("External recipient")).toBeInTheDocument();
		expect(screen.getByText("https://store.example.com/app")).toBeInTheDocument();
		await user.click(screen.getByRole("button", { name: "Approve and send" }));
		await waitFor(() => expect(mocks.api.approveSendRequest).toHaveBeenCalledWith("press@example.com", "r1", "token"));
		expect(mocks.stepUp).toHaveBeenCalledWith({
			tier: 1,
			mailboxId: "press@example.com",
			to: ["creator@else.org"],
			cc: "friend@else.org",
			bcc: undefined,
			subject: "Hello",
			body: REQUEST.body,
			attachmentIds: [],
		});
	});

	it("shows new reasons and asks for the typed recipient when the risk went up", async () => {
		const user = open();
		mocks.api.approveSendRequest.mockRejectedValueOnce(
			new ApiError(401, { error: "confirmation_required", risk: { tier: 2, reasons: ["Lookalike domain"] } }),
		);
		await user.click(await screen.findByRole("button", { name: "Approve and send" }));
		const phrase = await screen.findByLabelText('Type "creator@else.org" to confirm');
		expect(screen.getByText("Lookalike domain")).toBeInTheDocument();

		await user.click(screen.getByRole("button", { name: "Approve and send" }));
		expect(mocks.stepUp).toHaveBeenCalledTimes(1);
		await user.type(phrase, "creator@else.org");
		await user.click(screen.getByRole("button", { name: "Approve and send" }));
		await waitFor(() => expect(mocks.stepUp).toHaveBeenCalledTimes(2));
		expect(mocks.stepUp.mock.calls[1][0]).toMatchObject({ tier: 2 });
	});

	it("denies with the reason", async () => {
		const user = open();
		await user.type(await screen.findByLabelText(/Reason for denying/), "Too long");
		await user.click(screen.getByRole("button", { name: "Deny" }));
		await waitFor(() => expect(mocks.api.denySendRequest).toHaveBeenCalledWith("press@example.com", "r1", "Too long"));
		expect(mocks.stepUp).not.toHaveBeenCalled();
	});

	it("has no buttons once it is decided", async () => {
		open({ status: "denied", decidedBy: "owner@example.com", decidedAt: 1_800_000_100_000, denyReason: "Too long" });
		expect(await screen.findByText("Denied")).toBeInTheDocument();
		expect(screen.getByText("Too long")).toBeInTheDocument();
		expect(screen.queryByRole("button")).not.toBeInTheDocument();
	});
});
