// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

import { type PointerEvent, useRef, useState } from "react";

/** How far a finger must travel before letting go does something. */
export const SWIPE_COMMIT = 84;
/** Android uses the screen edges for its own back gesture. */
const EDGE = 24;

interface SwipeArgs {
	onRight?: () => void;
	onLeft?: () => void;
}

/**
 * Sideways swipe on a list row, for touch only. The browser keeps vertical
 * scrolling (`touch-pan-y` on the element) and cancels the pointer when it
 * takes over.
 */
export function useSwipe({ onRight, onLeft }: SwipeArgs) {
	const [dx, setDx] = useState(0);
	const start = useRef<{ x: number; y: number; on: boolean } | null>(null);
	const armed = useRef(false);

	const reset = () => {
		start.current = null;
		armed.current = false;
		setDx(0);
	};

	return {
		dx,
		handlers: {
			onPointerDown: (e: PointerEvent<HTMLElement>) => {
				if (e.pointerType !== "touch" || !e.isPrimary) return;
				if (e.clientX < EDGE || e.clientX > window.innerWidth - EDGE) return;
				start.current = { x: e.clientX, y: e.clientY, on: false };
			},
			onPointerMove: (e: PointerEvent<HTMLElement>) => {
				const s = start.current;
				if (!s) return;
				const x = e.clientX - s.x;
				if (!s.on) {
					if (Math.abs(x) < 10 || Math.abs(x) < 1.5 * Math.abs(e.clientY - s.y)) return;
					s.on = true;
					e.currentTarget.setPointerCapture?.(e.pointerId);
				}
				if (x > 0 ? !onRight : !onLeft) return setDx(0);
				const isArmed = Math.abs(x) >= SWIPE_COMMIT;
				if (isArmed && !armed.current) navigator.vibrate?.(8);
				armed.current = isArmed;
				setDx(x);
			},
			onPointerUp: () => {
				const run = armed.current ? (dx > 0 ? onRight : onLeft) : undefined;
				reset();
				run?.();
			},
			onPointerCancel: reset,
		},
	};
}
