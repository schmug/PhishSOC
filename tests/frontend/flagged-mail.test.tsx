// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import EmailIframe from "~/components/EmailIframe";
import SafeLinkInspector from "~/components/email-panel/SafeLinkInspector";
import SecurityVerdictPanel from "~/components/email-panel/SecurityVerdictPanel";
import type { Email } from "~/types";
import { scanFailedVerdict } from "../../workers/security/scan-failure";

let urls: object[] = [];
vi.mock("~/queries/emails", () => ({
	useEmailUrls: () => ({ data: { urls }, isLoading: false }),
}));
vi.mock("~/lib/feedback", () => ({
	useFeedback: () => ({ error: vi.fn(), success: vi.fn() }),
}));

async function bodyOf(html: string, defuseLinks: boolean) {
	const { container } = render(<EmailIframe body={html} defuseLinks={defuseLinks} />);
	const frame = container.querySelector("iframe") as HTMLIFrameElement;
	await waitFor(() => expect(frame.srcdoc).not.toBe(""));
	return new DOMParser().parseFromString(frame.srcdoc, "text/html").body;
}

describe("links in flagged mail", () => {
	const BUTTON =
		'<p>Hi</p><a href="https://evil.example/login" style="background:#00f !important;color:#fff"><b style="color:red">bank.example</b></a>';

	it("shows the real host after the text and drops the button look", async () => {
		const link = (await bodyOf(BUTTON, true)).querySelector("a") as HTMLAnchorElement;
		expect(link.textContent).toBe("bank.example → evil.example");
		expect(link.hasAttribute("style")).toBe(false);
		expect(link.querySelector("b")?.hasAttribute("style")).toBe(false);
	});

	it("calls out an address that can't be read", async () => {
		const link = (await bodyOf('<a href="//">Go</a>', true)).querySelector("a");
		expect(link?.textContent).toBe("Go → unreadable address");
	});

	it("leaves other mail as the sender wrote it", async () => {
		const link = (await bodyOf(BUTTON, false)).querySelector("a");
		expect(link?.textContent).toBe("bank.example");
	});
});

describe("SafeLinkInspector", () => {
	const HREF = "https://start.example/a";
	const show = (isFlagged: boolean) =>
		render(
			<SafeLinkInspector
				href={HREF}
				emailId="e1"
				mailboxId="m1"
				isFlagged={isFlagged}
				onClose={() => {}}
			/>,
		);
	beforeEach(() => {
		urls = [];
	});

	it("names where the link ends, not where it starts", () => {
		urls = [{ url: HREF, resolved_url: "https://end.example/x", verdict: "phishing" }];
		show(false);
		expect(screen.getByTestId("link-host")).toHaveTextContent("end.example");
		expect(screen.getByText("Do not open this link")).toBeInTheDocument();
	});

	it("never calls a link in flagged mail clean", () => {
		urls = [{ url: HREF, resolved_url: null, verdict: "clean" }];
		show(true);
		expect(screen.getByText("Be careful with this link")).toBeInTheDocument();
	});

	it("says when there was no scan", () => {
		show(false);
		expect(screen.getByText("This link has not been scanned")).toBeInTheDocument();
	});
});

describe("the warning on flagged mail", () => {
	const mail = (action: string, label: string) =>
		({
			id: "e1",
			security_verdict: JSON.stringify({
				action,
				score: 80,
				explanation: "Fails DMARC.",
				auth: { spf: "fail", dkim: "fail", dmarc: "fail" },
				classification: { label, confidence: 0.9, reasoning: "" },
				signals: [],
			}),
		}) as unknown as Email;

	it.each([
		["block", "phishing", "This is likely phishing", "Blocked"],
		["quarantine", "bec", "This is likely an impersonation scam", "Quarantined"],
		["tag", "phishing", "This could be phishing", "Flagged"],
		["block", "safe", "Be careful with this message", "Blocked"],
	])("%s + %s reads as %s", (action, label, headline, outcome) => {
		render(<SecurityVerdictPanel email={mail(action, label)} banner actions={<button type="button">Block</button>} />);
		expect(screen.getByText(headline)).toBeInTheDocument();
		expect(screen.getByText(outcome)).toBeInTheDocument();
		// The reason and what to do about it need no tap.
		expect(screen.getByText("Fails DMARC.")).toBeInTheDocument();
		expect(screen.getByRole("button", { name: "Block" })).toBeInTheDocument();
	});

	it("keeps every detail one tap away", () => {
		render(<SecurityVerdictPanel email={mail("block", "phishing")} banner />);
		fireEvent.click(screen.getByRole("button", { name: /likely phishing/ }));
		expect(screen.getByText("SPF")).toBeInTheDocument();
	});

	it("says a message was not scanned instead of guessing, and claims no checks", () => {
		const email = { id: "e1", security_verdict: JSON.stringify(scanFailedVerdict()) } as unknown as Email;
		render(<SecurityVerdictPanel email={email} banner actions={<button type="button">Block</button>} />);
		expect(screen.queryByText(/score /)).toBeNull();
		expect(screen.queryByText("Flagged")).toBeNull();
		expect(screen.getByRole("button", { name: "Block" })).toBeInTheDocument();
		fireEvent.click(screen.getByRole("button", { name: /Not scanned/ }));
		expect(screen.queryByText("SPF")).toBeNull();
	});
});
