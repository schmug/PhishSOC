// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

import { useEffect, useRef } from "react";
import { useHotkeys } from "~/hooks/useHotkeys";
import { PHONE_QUERY, useMediaQuery } from "~/hooks/useMediaQuery";
import { useUIStore } from "~/hooks/useUIStore";

interface TriageArgs<T> {
	rows: T[];
	isSelected: (row: T) => boolean;
	open: (row: T) => void;
	archive?: (row: T) => void;
	remove: (row: T) => void;
	toggleRead: (row: T) => void;
	toggleStar: (row: T) => void;
	compose?: () => void;
}

/**
 * Works a mail list from the keyboard, and decides what comes next once a
 * message leaves it. Rows must render `data-row` in list order.
 *
 * Keys act on the open message, or on the focused row when none is open.
 */
export function useTriage<T>(args: TriageArgs<T>) {
	const { rows, isSelected, open } = args;
	const { closePanel, closeCompose, isComposing, selectedEmailId } = useUIStore();
	const isPhone = useMediaQuery(PHONE_QUERY);
	const listRef = useRef<HTMLDivElement>(null);

	const rowEls = () => [...(listRef.current?.querySelectorAll<HTMLElement>("[data-row]") ?? [])];
	const selected = rows.findIndex(isSelected);
	const current = () =>
		selected >= 0
			? selected
			: rowEls().indexOf(document.activeElement?.closest<HTMLElement>("[data-row]") as HTMLElement);

	useEffect(() => {
		if (selected >= 0) rowEls()[selected]?.scrollIntoView?.({ block: "nearest" });
	}, [selected]);

	/**
	 * Call when `row` leaves the list. A desktop moves on to the next message; a
	 * phone goes back to the list, where the thumb already is.
	 */
	const leave = (row: T) => {
		if (!isSelected(row)) return;
		const i = rows.indexOf(row);
		const next = rows[i + 1] ?? rows[i - 1];
		if (isPhone || !next) closePanel();
		else open(next);
	};

	const move = (step: number) => {
		const i = current();
		const next = i < 0 ? 0 : i + step;
		if (!rows[next]) return;
		if (selectedEmailId) open(rows[next]);
		else rowEls()[next]?.focus();
	};
	const act = (fn: ((row: T) => void) | undefined, leaves = false) => () => {
		const i = current();
		if (!fn || !rows[i]) return false;
		fn(rows[i]);
		// The row under the keyboard is about to go: keep the place in the list.
		if (leaves && !selectedEmailId) {
			setTimeout(() => (rowEls()[i] ?? rowEls()[i - 1])?.focus(), 60);
		}
	};

	useHotkeys(
		isComposing
			? { Escape: closeCompose }
			: {
					j: () => move(1),
					k: () => move(-1),
					e: act(args.archive, true),
					"#": act(args.remove, true),
					Delete: act(args.remove, true),
					u: act(args.toggleRead),
					s: act(args.toggleStar),
					c: args.compose,
					Escape: selectedEmailId ? closePanel : undefined,
				},
	);

	return { listRef, leave };
}
