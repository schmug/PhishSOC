// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

import { useEffect, useRef } from "react";
import { useLocation, useNavigate } from "react-router";
import { useMediaQuery } from "~/hooks/useMediaQuery";
import { useUIStore } from "~/hooks/useUIStore";

/**
 * On phones an open message or composer covers the list, so the system back
 * button must close it instead of leaving the page. The pane itself is store
 * state, not a route, so mirror how many layers are open into the history
 * entry's state and keep the two in step in both directions.
 */
export function usePaneHistory() {
	const isPhone = useMediaQuery("(max-width: 767px)");
	const navigate = useNavigate();
	const location = useLocation();
	const { selectedEmailId, isComposing, closePanel, closeCompose } = useUIStore();

	const layers = (selectedEmailId ? 1 : 0) + (isComposing ? 1 : 0);
	const inHistory = (location.state as { paneLayers?: number } | null)?.paneLayers ?? 0;
	const prev = useRef({ layers: 0, inHistory });

	useEffect(() => {
		const before = prev.current;
		prev.current = { layers, inHistory };
		// A deep link still being consumed: wait until its params are gone, or
		// going back would open the message again.
		if (!isPhone || layers === inHistory || /[?&]email=/.test(location.search)) return;

		const wentBack = inHistory < before.inHistory && layers === before.layers;
		if (wentBack) {
			if (layers === 2) closeCompose();
			else closePanel();
		} else if (layers > inHistory) {
			navigate(location, { state: { paneLayers: inHistory + 1 } });
		} else if (layers < before.layers) {
			navigate(layers - inHistory);
		} else {
			// Reloaded while a message was open: the entry says open, nothing is.
			navigate(location, { replace: true, state: null });
		}
	}, [isPhone, layers, inHistory, location, navigate, closePanel, closeCompose]);
}
