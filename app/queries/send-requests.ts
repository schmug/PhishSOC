// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback } from "react";
import api from "~/services/api";
import { queryKeys } from "./keys";

export function useSendRequests(mailboxId: string) {
	return useQuery({
		queryKey: queryKeys.sendRequests.list(mailboxId),
		queryFn: ({ signal }) => api.listSendRequests(mailboxId, { signal }),
		enabled: !!mailboxId,
	});
}

export function useSendRequest(mailboxId: string, requestId: string) {
	return useQuery({
		queryKey: queryKeys.sendRequests.detail(mailboxId, requestId),
		queryFn: ({ signal }) => api.getSendRequest(mailboxId, requestId, { signal }),
		enabled: !!mailboxId && !!requestId,
		// The message never changes, and a refetch would redraw it mid-read.
		refetchOnWindowFocus: false,
	});
}

/** Refresh the requests, the bell count and the mail lists after a decision. */
export function useRefreshSendRequests(mailboxId: string) {
	const queryClient = useQueryClient();
	return useCallback(
		() =>
			Promise.all([
				queryClient.invalidateQueries({ queryKey: queryKeys.sendRequests.list(mailboxId) }),
				queryClient.invalidateQueries({ queryKey: queryKeys.dashboard(mailboxId) }),
				queryClient.invalidateQueries({ queryKey: ["emails", mailboxId] }),
			]),
		[queryClient, mailboxId],
	);
}
