// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

import { useQueryClient } from "@tanstack/react-query";
import { useCallback } from "react";
import { Folders } from "shared/folders";
import { useFeedback } from "~/lib/feedback";
import { queryKeys } from "~/queries/keys";
import api from "~/services/api";
import type { Email } from "~/types";

/** Deleting is a move that can be undone, except where only the real thing is left. */
export function canTrash(folder: string): boolean {
	return folder !== Folders.TRASH && folder !== Folders.DRAFT;
}

interface MoveArgs {
	mailboxId: string;
	email: Email;
	/** Folder the conversation is being moved out of. */
	from: string;
	to: string;
	/** Past-tense toast text, e.g. "Archived". */
	done: string;
}

/**
 * Move every message of a conversation that sits in `from`, drop the row at
 * once, and offer Undo. Moving only the newest message would leave the older
 * ones behind and the conversation would pop straight back into the list.
 */
export function useMoveConversation() {
	const qc = useQueryClient();
	const feedback = useFeedback();

	return useCallback(
		async ({ mailboxId, email, from, to, done }: MoveArgs) => {
			const refresh = () => {
				qc.invalidateQueries({ queryKey: ["emails", mailboxId] });
				qc.invalidateQueries({ queryKey: queryKeys.folders.list(mailboxId) });
				qc.invalidateQueries({ queryKey: queryKeys.unifiedInbox.all });
			};
			const dropRow = (cached: unknown) => {
				const list = cached as { emails?: Array<Email & { mailbox_id?: string }> } | undefined;
				if (!Array.isArray(list?.emails)) return cached;
				return {
					...list,
					emails: list.emails.filter(
						(e) => e.id !== email.id || (e.mailbox_id !== undefined && e.mailbox_id !== mailboxId),
					),
				};
			};
			qc.setQueriesData({ queryKey: ["emails", mailboxId] }, dropRow);
			qc.setQueriesData({ queryKey: queryKeys.unifiedInbox.all }, dropRow);

			const moveAll = async (ids: string[], folderId: string) => {
				const results = await Promise.allSettled(
					ids.map((id) => api.moveEmail(mailboxId, id, folderId)),
				);
				if (results.some((r) => r.status === "rejected")) throw new Error("move failed");
			};

			try {
				let ids = [email.id];
				if (email.thread_id && email.thread_count !== 1) {
					const thread = (await api.getThread(mailboxId, email.thread_id)) as Email[];
					const inFolder = thread.filter((m) => m.folder_id === from).map((m) => m.id);
					ids = [...new Set([email.id, ...inFolder])];
				}
				await moveAll(ids, to);
				feedback.undo(done, () => {
					moveAll(ids, from)
						.catch(() => feedback.error("Couldn't undo the move."))
						.finally(refresh);
				});
			} catch {
				feedback.error("Couldn't move the conversation.");
			} finally {
				refresh();
			}
		},
		[qc, feedback],
	);
}
