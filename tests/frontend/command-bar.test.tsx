// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

import { screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { useLocation } from "react-router";
import { describe, expect, it, vi } from "vitest";
import CommandBar from "~/components/phishsoc/CommandBar";
import type { Folder, Mailbox } from "~/types";
import { renderWithProviders } from "./test-utils";

function Where() {
	const { pathname, search } = useLocation();
	return <output>{pathname + search}</output>;
}

function setup() {
	const onShowShortcuts = vi.fn();
	renderWithProviders(
		<>
			<CommandBar
				mailboxId="a@x.test"
				mailboxes={[
					{ id: "a@x.test", email: "a@x.test", name: "A" } as Mailbox,
					{ id: "b@y.test", email: "b@y.test", name: "B" } as Mailbox,
				]}
				folders={[{ id: "quarantine", name: "Quarantine", unreadCount: 2 } as Folder]}
				onShowShortcuts={onShowShortcuts}
			/>
			<Where />
		</>,
	);
	return { user: userEvent.setup(), onShowShortcuts };
}

describe("CommandBar", () => {
	it("goes to a folder by name", async () => {
		const { user } = setup();
		await user.keyboard("/quar{ArrowDown}{ArrowDown}{Enter}");
		expect(screen.getByRole("status")).toHaveTextContent("/mailbox/a%40x.test/emails/quarantine");
	});

	it("still searches mail when Enter is pressed on a word that names a page", async () => {
		const { user } = setup();
		await user.keyboard("/quarantine{Enter}");
		expect(screen.getByRole("status")).toHaveTextContent("/mailbox/a%40x.test/search?q=quarantine");
	});

	it("switches mailbox with a click", async () => {
		const { user } = setup();
		await user.click(screen.getByRole("searchbox"));
		await user.keyboard("b@y");
		await user.click(screen.getByRole("option", { name: /^b@y.test/ }));
		expect(screen.getByRole("status")).toHaveTextContent("/mailbox/b%40y.test/emails/inbox");
		expect(screen.queryByRole("listbox")).toBeNull();
	});

	it("opens the shortcut list", async () => {
		const { user, onShowShortcuts } = setup();
		await user.click(screen.getByRole("searchbox"));
		await user.keyboard("shortcuts");
		await user.click(screen.getByRole("option", { name: /keyboard/i }));
		expect(onShowShortcuts).toHaveBeenCalled();
	});
});
