// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import type { DraftRequest } from "shared/draft";
import type { FollowUpInput } from "shared/follow-up";
import api from "~/services/api";
import { queryKeys } from "./keys";

export function useToday() {
	return useQuery({
		queryKey: queryKeys.today,
		queryFn: ({ signal }) => api.getToday({ signal }),
		refetchInterval: 60_000,
		refetchOnWindowFocus: true,
	});
}

export function useFollowUp(mailboxId: string, threadId: string, enabled: boolean) {
	return useQuery({
		queryKey: queryKeys.followUp(mailboxId, threadId),
		queryFn: ({ signal }) => api.getFollowUp(mailboxId, threadId, { signal }),
		enabled,
	});
}

export function useSetFollowUp() {
	const qc = useQueryClient();
	return useMutation({
		mutationFn: ({ mailboxId, threadId, input }: { mailboxId: string; threadId: string; input: FollowUpInput }) =>
			api.setFollowUp(mailboxId, threadId, input),
		onSuccess: (_data, { mailboxId, threadId }) =>
			Promise.all([
				qc.invalidateQueries({ queryKey: queryKeys.today }),
				qc.invalidateQueries({ queryKey: queryKeys.followUp(mailboxId, threadId) }),
			]),
	});
}

/** Have the assistant write a draft, or change the one there is. */
export function useRequestDraft() {
	const qc = useQueryClient();
	return useMutation({
		mutationFn: ({ mailboxId, threadId, input }: { mailboxId: string; threadId: string; input: DraftRequest }) =>
			api.requestDraft(mailboxId, threadId, input),
		onSuccess: (_data, { mailboxId }) =>
			Promise.all([
				qc.invalidateQueries({ queryKey: queryKeys.today }),
				qc.invalidateQueries({ queryKey: ["emails", mailboxId] }),
			]),
	});
}

/** Let any agent answer the conversation again. */
export function useClearClaim() {
	const qc = useQueryClient();
	return useMutation({
		mutationFn: ({ mailboxId, threadId }: { mailboxId: string; threadId: string }) => api.clearClaim(mailboxId, threadId),
		onSuccess: (_data, { mailboxId, threadId }) =>
			Promise.all([
				qc.invalidateQueries({ queryKey: queryKeys.today }),
				qc.invalidateQueries({ queryKey: queryKeys.followUp(mailboxId, threadId) }),
			]),
	});
}

export function useUndoAgentActions() {
	const qc = useQueryClient();
	return useMutation({
		mutationFn: async (actions: Array<{ mailbox: string; id: number }>) => {
			const results = await Promise.allSettled(actions.map((a) => api.undoAgentAction(a.mailbox, a.id)));
			const failed = results.find((r) => r.status === "rejected");
			if (failed) throw failed.reason;
		},
		// Also after a failure, because some of them may have been undone.
		onSettled: () =>
			Promise.all([
				qc.invalidateQueries({ queryKey: queryKeys.today }),
				qc.invalidateQueries({ queryKey: ["follow-up"] }),
				qc.invalidateQueries({ queryKey: ["emails"] }),
				qc.invalidateQueries({ queryKey: queryKeys.unifiedInbox.all }),
			]),
	});
}
