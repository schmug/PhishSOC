// Copyright (c) 2026 Cloudflare, Inc.
// Licensed under the Apache 2.0 license found in the LICENSE file or at:
//     https://opensource.org/licenses/Apache-2.0

import { Button, Pagination, Tooltip } from "@cloudflare/kumo";
import {
	ArchiveIcon,
	ArrowsClockwiseIcon,
	EnvelopeSimpleIcon,
	FileIcon,
	PaperPlaneTiltIcon,
	PencilSimpleIcon,
	ShieldWarningIcon,
	TrashIcon,
	TrayIcon,
} from "@phosphor-icons/react";
import { useQueryClient } from "@tanstack/react-query";
import { useEffect, useMemo, useRef, useState } from "react";
import { useLocation, useParams, useSearchParams } from "react-router";
import { Folders, getFolderDisplayName } from "shared/folders";
import ComposeButton from "~/components/ComposeButton";
import EmailListRow, { EmailListSkeleton, hasUnread } from "~/components/EmailListRow";
import LoadError from "~/components/LoadError";
import MailboxSplitView from "~/components/MailboxSplitView";
import WaitingStrip from "~/components/WaitingStrip";
import { useFeedback } from "~/lib/feedback";
import {
	useDeleteEmail,
	useEmails,
	useMarkThreadRead,
	useUpdateEmail,
} from "~/queries/emails";
import { useFolders } from "~/queries/folders";
import { queryKeys } from "~/queries/keys";
import type { PaneState } from "~/hooks/useBackLayer";
import { canTrash, useMoveConversation } from "~/hooks/useMoveConversation";
import { useRememberOpen } from "~/hooks/useRememberOpen";
import { useTriage } from "~/hooks/useTriage";
import { useUIStore } from "~/hooks/useUIStore";
import type { Email } from "~/types";

const PAGE_SIZE = 25;

const FOLDER_EMPTY_STATES: Record<
	string,
	{
		icon: React.ReactNode;
		title: string;
		description: string;
		showCompose?: boolean;
	}
> = {
	[Folders.INBOX]: {
		icon: <TrayIcon size={48} weight="thin" className="text-ink-3" />,
		title: "Your inbox is empty",
		description:
			"New emails will appear here when they arrive. Send an email to get the conversation started.",
		showCompose: true,
	},
	[Folders.SENT]: {
		icon: (
			<PaperPlaneTiltIcon size={48} weight="thin" className="text-ink-3" />
		),
		title: "No sent emails",
		description: "Emails you send will show up here.",
		showCompose: true,
	},
	[Folders.DRAFT]: {
		icon: <FileIcon size={48} weight="thin" className="text-ink-3" />,
		title: "No drafts",
		description: "Emails you're still working on will be saved here.",
		showCompose: true,
	},
	[Folders.ARCHIVE]: {
		icon: <ArchiveIcon size={48} weight="thin" className="text-ink-3" />,
		title: "Archive is empty",
		description:
			"Move emails here to keep your inbox clean without deleting them.",
	},
	[Folders.TRASH]: {
		icon: <TrashIcon size={48} weight="thin" className="text-ink-3" />,
		title: "Trash is empty",
		description:
			"Deleted emails will appear here. You can restore them or permanently delete them.",
	},
	[Folders.QUARANTINE]: {
		icon: <ShieldWarningIcon size={48} weight="thin" className="text-ink-3" />,
		title: "No quarantined emails",
		description:
			"Emails the security pipeline classifies as high-risk appear here. Review and release to inbox if safe.",
	},
};

function FolderEmptyState({
	folder,
	onCompose,
}: {
	folder?: string;
	onCompose: () => void;
}) {
	const config = (folder && FOLDER_EMPTY_STATES[folder]) || {
		icon: (
			<EnvelopeSimpleIcon size={48} weight="thin" className="text-ink-3" />
		),
		title: "No emails",
		description: "This folder is empty.",
	};

	return (
		<div className="flex flex-col items-center justify-center py-24 px-6 text-center">
			<div className="mb-4">{config.icon}</div>
			<h3 className="text-base font-semibold text-ink mb-1.5">
				{config.title}
			</h3>
			<p className="text-sm text-ink-3 max-w-xs mb-5">
				{config.description}
			</p>
			{"showCompose" in config && config.showCompose && (
				<Button
					variant="primary"
					size="sm"
					icon={<PencilSimpleIcon size={16} />}
					onClick={onCompose}
				>
					Compose
				</Button>
			)}
		</div>
	);
}

export default function EmailListRoute() {
	const { mailboxId, folder } = useParams<{
		mailboxId: string;
		folder: string;
	}>();
	const {
		selectedEmailId,
		isComposing,
		selectEmail,
		closePanel,
		startCompose,
	} = useUIStore();
	const [page, setPage] = useState(1);
	const [searchParams, setSearchParams] = useSearchParams();

	const queryClient = useQueryClient();
	const updateEmail = useUpdateEmail();
	const markThreadRead = useMarkThreadRead();
	const deleteEmail = useDeleteEmail();
	const moveConversation = useMoveConversation();
	const feedback = useFeedback();

	const params = useMemo(
		() => ({
			folder: folder || "",
			page: String(page),
			limit: String(PAGE_SIZE),
		}),
		[folder, page],
	);

	// Live updates arrive via the per-mailbox WebSocket subscription mounted
	// in `app/routes/mailbox.tsx`, which invalidates this query on each new
	// email. The manual refresh button below remains as an explicit fallback.
	const {
		data: emailData,
		isFetching: isRefreshing,
		isError,
	} = useEmails(mailboxId, params);

	const emails = emailData?.emails ?? [];
	const totalCount = emailData?.totalCount ?? 0;

	const { data: folders = [] } = useFolders(mailboxId);

	const folderName = useMemo(() => {
		const found = folders.find((f) => f.id === folder);
		return found?.name ?? (folder ? getFolderDisplayName(folder) : "Inbox");
	}, [folders, folder]);

	const showCompose = !!(folder && FOLDER_EMPTY_STATES[folder]?.showCompose);

	const reopen = (useLocation().state as PaneState | null)?.open;

	// Track folder identity to detect folder changes vs page changes
	const prevFolderRef = useRef<string | undefined>(undefined);

	useEffect(() => {
		const folderChanged = prevFolderRef.current !== `${mailboxId}/${folder}`;
		prevFolderRef.current = `${mailboxId}/${folder}`;

		if (folderChanged) {
			closePanel();
			setPage(1);
			// A reload, or coming back from another page, reopens what was open.
			if (reopen?.mailboxId === mailboxId && reopen?.emailId) selectEmail(reopen.emailId);
		}
	}, [mailboxId, folder, closePanel]);
	useRememberOpen(mailboxId, selectedEmailId);

	// Deep-link support (issue #563): opening `?email=<id>` (e.g. from an
	// operator notification webhook) auto-selects that message's reading
	// panel, then drops the param so it doesn't re-trigger on refetch/refresh.
	useEffect(() => {
		const emailId = searchParams.get("email");
		if (!emailId) return;
		selectEmail(emailId);
		setSearchParams(
			(prev) => {
				const next = new URLSearchParams(prev);
				next.delete("email");
				return next;
			},
			{ replace: true },
		);
	}, [searchParams, selectEmail, setSearchParams]);

	const toggleStar = (email: Email) => {
		if (mailboxId)
			updateEmail.mutate(
				{ mailboxId, id: email.id, data: { starred: !email.starred } },
				{ onError: () => feedback.error("Couldn't update email.") },
			);
	};

	const toggleRead = (email: Email) => {
		if (mailboxId)
			updateEmail.mutate(
				{ mailboxId, id: email.id, data: { read: !email.read } },
				{ onError: () => feedback.error("Couldn't update email.") },
			);
	};

	const handleDelete = (email: Email) => {
		if (!mailboxId || !folder) return;
		if (canTrash(folder)) {
			moveConversation({ mailboxId, email, from: folder, to: Folders.TRASH, done: "Moved to Trash" });
		} else {
			if (!window.confirm("Delete this email for good? This can't be undone.")) return;
			deleteEmail.mutate(
				{ mailboxId, id: email.id },
				{ onError: () => feedback.error("Couldn't delete email.") },
			);
		}
		leave(email);
	};

	const canArchive = folder !== Folders.ARCHIVE && folder !== Folders.DRAFT;
	const handleArchive = (email: Email) => {
		if (!mailboxId || !folder) return;
		moveConversation({ mailboxId, email, from: folder, to: Folders.ARCHIVE, done: "Archived" });
		leave(email);
	};

	const handleRefresh = () => {
		if (mailboxId) {
			queryClient.invalidateQueries({ queryKey: ["emails", mailboxId] });
			queryClient.invalidateQueries({
				queryKey: queryKeys.folders.list(mailboxId),
			});
		}
	};

	const handleRowClick = (email: Email) => {
		selectEmail(email.id);
		if (mailboxId && hasUnread(email)) {
			if (email.thread_id && email.thread_count && email.thread_count > 1) {
				markThreadRead.mutate(
					{
						mailboxId,
						threadId: email.thread_id,
					},
					{ onError: () => feedback.error("Couldn't mark thread read.") },
				);
			} else {
				updateEmail.mutate(
					{
						mailboxId,
						id: email.id,
						data: { read: true },
					},
					{ onError: () => feedback.error("Couldn't update email.") },
				);
			}
		}
	};

	const isSelected = (email: Email) => selectedEmailId === email.id;
	const { listRef, leave } = useTriage({
		rows: emails,
		isSelected,
		open: handleRowClick,
		archive: canArchive ? handleArchive : undefined,
		remove: handleDelete,
		toggleRead,
		toggleStar,
		compose: () => startCompose(),
	});

	return (
		<MailboxSplitView
			selectedEmailId={selectedEmailId}
			isComposing={isComposing}
			onDone={() => {
				const open = emails.find(isSelected);
				if (open) leave(open);
				else closePanel();
			}}
		>
				{/* Folder header */}
				<div className="flex h-12 md:h-16 items-center justify-between gap-3 px-4 shrink-0 md:px-5 md:border-b md:border-line">
					<div className="flex min-w-0 items-baseline gap-2.5">
						<h1 className="pp-serif truncate text-[26px] leading-none text-ink">
							{folderName}
						</h1>
						{totalCount > 0 && (
							<span className="min-w-0 shrink-[999] truncate text-[13px] text-ink-3">
								{totalCount} conversation{totalCount !== 1 ? "s" : ""}
							</span>
						)}
					</div>
					<div className="flex items-center gap-1.5 shrink-0">
						<Tooltip
							content={isRefreshing ? "Refreshing..." : "Refresh"}
							side="bottom"
							asChild
						>
							<Button
								variant="ghost"
								shape="square"
								size="sm"
								icon={
									<ArrowsClockwiseIcon
										size={18}
										className={isRefreshing ? "animate-spin" : ""}
									/>
								}
								onClick={handleRefresh}
								disabled={isRefreshing}
								aria-label="Refresh"
							/>
						</Tooltip>
						{showCompose && <ComposeButton onClick={() => startCompose()} />}
					</div>
				</div>

				{mailboxId && folder === Folders.INBOX && <WaitingStrip mailboxId={mailboxId} />}

				{/* Email rows */}
				<div ref={listRef} className={`@container flex-1 overflow-y-auto ${showCompose ? "max-md:pb-24" : ""}`}>
				{isError && emails.length > 0 && (
					<div role="alert" className="border-b border-line bg-suspect-tint px-4 py-2 text-[13px] text-ink md:px-5">
						Couldn't refresh. This is the mail from the last load.
					</div>
				)}
				{isRefreshing && emails.length === 0 ? (
					<EmailListSkeleton />
				) : isError && emails.length === 0 ? (
					<LoadError title={`Couldn't load ${folderName}`} onRetry={handleRefresh} />
				) : emails.length > 0 ? (
						<div>
							{emails.map((email) => (
								<EmailListRow
									key={email.id}
									email={email}
									isSelected={isSelected(email)}
									onOpen={() => handleRowClick(email)}
									onToggleStar={() => toggleStar(email)}
									onToggleRead={() => toggleRead(email)}
									onDelete={() => handleDelete(email)}
									onArchive={canArchive ? () => handleArchive(email) : undefined}
								/>
							))}
						</div>
					) : (
						<FolderEmptyState
							folder={folder}
							onCompose={() => startCompose()}
						/>
					)}
				{totalCount > PAGE_SIZE && (
					<div className="flex justify-center bg-paper px-4 py-2.5 border-t border-line md:sticky md:bottom-0">
						<Pagination
							page={page}
							setPage={setPage}
							perPage={PAGE_SIZE}
							totalCount={totalCount}
						/>
					</div>
				)}
				</div>
		</MailboxSplitView>
	);
}
