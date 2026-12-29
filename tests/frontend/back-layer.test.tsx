// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

import { act, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { useState } from "react";
import { useLocation, useNavigate } from "react-router";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { type PaneState, useBackLayer, useBackLayers } from "~/hooks/useBackLayer";
import { renderWithProviders } from "./test-utils";

let back: () => void;

function Layer({ name }: { name: string }) {
	const [open, setOpen] = useState(false);
	useBackLayer(open, () => setOpen(false));
	return (
		<button type="button" onClick={() => setOpen((o) => !o)}>
			{`${name} ${open ? "open" : "closed"}`}
		</button>
	);
}

function Page() {
	useBackLayers();
	const navigate = useNavigate();
	back = () => navigate(-1);
	const state = useLocation().state as PaneState | null;
	return (
		<>
			<Layer name="message" />
			<Layer name="sheet" />
			<output>{state?.layers ?? 0}</output>
		</>
	);
}

describe("phone back button", () => {
	const original = window.matchMedia;
	const setPhone = (matches: boolean) => {
		window.matchMedia = vi.fn().mockImplementation((media: string) => ({
			matches,
			media,
			addEventListener: vi.fn(),
			removeEventListener: vi.fn(),
		}));
	};
	beforeEach(() => setPhone(true));
	afterEach(() => {
		window.matchMedia = original;
	});

	it("closes only the layer on top", async () => {
		const user = userEvent.setup();
		renderWithProviders(<Page />);
		await user.click(screen.getByText("message closed"));
		await user.click(screen.getByText("sheet closed"));
		expect(screen.getByRole("status")).toHaveTextContent("2");

		await act(async () => back());
		expect(screen.getByText("sheet closed")).toBeInTheDocument();
		expect(screen.getByText("message open")).toBeInTheDocument();

		await act(async () => back());
		expect(screen.getByText("message closed")).toBeInTheDocument();
	});

	it("gives the history entry back when a layer closes by itself", async () => {
		const user = userEvent.setup();
		renderWithProviders(<Page />);
		await user.click(screen.getByText("message closed"));
		await user.click(screen.getByText("message open"));
		expect(screen.getByRole("status")).toHaveTextContent("0");
	});

	it("leaves history alone on a desktop", async () => {
		setPhone(false);
		const user = userEvent.setup();
		renderWithProviders(<Page />);
		await user.click(screen.getByText("message closed"));
		expect(screen.getByRole("status")).toHaveTextContent("0");
	});
});
