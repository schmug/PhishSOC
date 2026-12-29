// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

import { useEffect, useRef } from "react";

/** Keys by `KeyboardEvent.key`. A handler that returns false lets the key through. */
export type Hotkeys = Record<string, (() => unknown) | undefined>;

/**
 * Single-key shortcuts. They stay quiet while someone types, while a dialog has
 * the keyboard, and with Ctrl, Cmd or Alt held.
 */
export function useHotkeys(keys: Hotkeys) {
	const ref = useRef(keys);
	ref.current = keys;

	useEffect(() => {
		const onKey = (e: KeyboardEvent) => {
			if (e.defaultPrevented || e.ctrlKey || e.metaKey || e.altKey) return;
			const target = e.target as HTMLElement | null;
			if (target?.closest?.("input, textarea, select, [contenteditable='true'], [role='menu']"))
				return;
			// Toasts are dialogs too, but they don't take the keyboard.
			if (document.querySelector("[role='dialog']:not([aria-modal='false'])")) return;
			const run = ref.current[e.key];
			if (run && run() !== false) e.preventDefault();
		};
		window.addEventListener("keydown", onKey);
		return () => window.removeEventListener("keydown", onKey);
	}, []);
}
