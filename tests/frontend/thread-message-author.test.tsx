// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

/** An open conversation says which AI wrote a draft or a sent mail. */

import { render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import type { Email } from "~/types";

vi.mock("~/components/EmailIframe", () => ({ default: () => null }));

import SingleMessageView from "~/components/email-panel/SingleMessageView";
import ThreadMessage from "~/components/email-panel/ThreadMessage";

const email: Email = {
	id: "d1", subject: "Re: Key", sender: "me@x.test", recipient: "a@y.test", date: "2026-12-30T12:00:00Z",
	read: true, starred: false, created_by: "agent", drafted_by: "Support desk",
};
const thread = (e: Email, isExpanded: boolean) =>
	render(<ThreadMessage email={e} mailboxEmail="me@x.test" isDraft={e.created_by === "agent"} isLast isExpanded={isExpanded} onToggleExpand={() => {}} />);

describe("author of a message", () => {
	it("is named on a draft, open and collapsed", () => {
		thread(email, true);
		expect(screen.getByText("Drafted by Support desk (AI)")).toBeInTheDocument();
		thread(email, false);
		expect(screen.getByText(/drafted by Support desk \(AI\)/)).toBeInTheDocument();
	});

	it("is named on sent mail a person changed, and on a message with no thread", () => {
		thread({ ...email, created_by: "user" }, true);
		render(<SingleMessageView email={{ ...email, created_by: "user" }} onPreviewImage={() => {}} />);
		expect(screen.getAllByText("Drafted by Support desk (AI), edited by a person")).toHaveLength(2);
	});

	it("is left out when a person wrote it", () => {
		thread({ ...email, created_by: "user", drafted_by: null }, true);
		expect(screen.queryByText(/drafted by/i)).toBeNull();
	});
});
