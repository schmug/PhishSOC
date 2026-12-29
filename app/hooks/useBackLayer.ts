// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

import { useEffect, useId, useRef } from "react";
import { useLocation, useNavigate } from "react-router";
import { create } from "zustand";
import { PHONE_QUERY, useMediaQuery } from "~/hooks/useMediaQuery";

interface Layer {
	id: string;
	close: () => void;
}

const useLayers = create<{ layers: Layer[] }>(() => ({ layers: [] }));

/** What this app keeps in a history entry's state. */
export interface PaneState {
	/** How many layers were open on top of the page. */
	layers?: number;
	/** The message that was open, so a reload brings it back. */
	open?: { mailboxId: string; emailId: string } | null;
}

/**
 * Marks something that covers the page (an open message, the composer, a menu,
 * a sheet) as closable with the phone's back button. The last one opened
 * closes first. `useBackLayers` does the history work.
 */
export function useBackLayer(open: boolean, close: () => void) {
	const id = useId();
	const closeRef = useRef(close);
	closeRef.current = close;

	useEffect(() => {
		if (!open) return;
		useLayers.setState((s) => ({
			layers: [...s.layers, { id, close: () => closeRef.current() }],
		}));
		return () =>
			useLayers.setState((s) => ({ layers: s.layers.filter((l) => l.id !== id) }));
	}, [open, id]);
}

/**
 * Gives every open layer its own history entry on phones, and closes the top
 * layer when the person goes back. Mounted once, by the app shell.
 */
export function useBackLayers() {
	const isPhone = useMediaQuery(PHONE_QUERY);
	const navigate = useNavigate();
	const location = useLocation();
	const depth = useLayers((s) => s.layers.length);
	const state = location.state as PaneState | null;
	const inHistory = state?.layers ?? 0;
	const prev = useRef<{ depth: number; inHistory: number } | null>(null);

	useEffect(() => {
		const before = prev.current;
		prev.current = { depth, inHistory };
		// A deep link is still being consumed while its params are there: going back
		// to it would open the message a second time.
		if (!isPhone || !before || depth === inHistory) return;
		if (/[?&]email=/.test(location.search)) return;

		if (inHistory < before.inHistory && depth === before.depth) {
			useLayers
				.getState()
				.layers.slice(inHistory)
				.reverse()
				.forEach((l) => l.close());
		} else if (depth > inHistory) {
			navigate(location, { state: { ...state, layers: inHistory + 1 } });
		} else if (depth < before.depth) {
			navigate(depth - inHistory);
		}
		// Otherwise a reload came back with fewer layers than its entry says. The
		// missing ones may still be opening, and going back works either way.
	}, [isPhone, depth, inHistory, location, navigate, state]);
}
