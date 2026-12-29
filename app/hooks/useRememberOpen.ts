// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

import { useEffect, useRef } from "react";
import { useLocation, useNavigate } from "react-router";
import type { PaneState } from "~/hooks/useBackLayer";

/**
 * Notes the open message in the page's history entry, so a reload or a trip to
 * another page and back brings it up again. The address stays clean: a
 * message id in it would reopen the message from every bookmark.
 */
export function useRememberOpen(mailboxId: string | null | undefined, emailId: string | null) {
	const navigate = useNavigate();
	const location = useLocation();
	const state = location.state as PaneState | null;
	const isFirst = useRef(true);

	useEffect(() => {
		// The first run still sees the page before a remembered message reopened.
		if (isFirst.current) {
			isFirst.current = false;
			return;
		}
		if (/[?&]email=/.test(location.search)) return;
		if ((state?.open?.emailId ?? null) === emailId) return;
		navigate(location, {
			replace: true,
			preventScrollReset: true,
			state: { ...state, open: emailId && mailboxId ? { mailboxId, emailId } : null },
		});
	}, [mailboxId, emailId, location, navigate, state]);
}
