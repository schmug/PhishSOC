// Copyright (c) 2026 Cloudflare, Inc.
// Licensed under the Apache 2.0 license found in the LICENSE file or at:
//     https://opensource.org/licenses/Apache-2.0

import { Button, Tooltip } from "@cloudflare/kumo";
import {
	ArchiveIcon,
	ArrowBendDoubleUpLeftIcon,
	ArrowBendUpLeftIcon,
	ArrowBendUpRightIcon,
	ArrowLeftIcon,
	CodeIcon,
	DotsThreeVerticalIcon,
	EnvelopeOpenIcon,
	EnvelopeSimpleIcon,
	FolderSimpleIcon,
	PaperPlaneTiltIcon,
	PencilSimpleIcon,
	ShieldCheckIcon,
	StarIcon,
	TrashIcon,
	XIcon,
} from "@phosphor-icons/react";
import { useEffect, useRef, useState } from "react";
import { Folders } from "shared/folders";
import BlockSenderButton from "~/components/BlockSenderButton";
import FollowUpButton from "~/components/FollowUpButton";
import NotPhishButton from "~/components/NotPhishButton";
import ToolButton from "~/components/email-panel/ToolButton";
import ReportPhishButton from "~/components/ReportPhishButton";
import { FolderIcon } from "~/components/phishsoc/folder-icon";
import { useBackLayer } from "~/hooks/useBackLayer";
import type { Email, Folder } from "~/types";

interface EmailPanelToolbarProps {
	email: Email;
	mailboxId?: string;
	isDraftFolder: boolean;
	isSending: boolean;
	/** Sidecar (Gmail-polled) mailbox: blocklist `reject` degrades to drop. */
	isSidecar?: boolean;
	/** The warning on the message carries the phishing actions instead. */
	isFlagged?: boolean;
	moveToFolders: Folder[];
	onBack: () => void;
	onSendDraft: () => void;
	onEditDraft: () => void;
	/** Omitted for drafts and mail already in Archive. */
	onArchive?: () => void;
	onToggleStar: () => void;
	onToggleRead: () => void;
	onMove: (folderId: string) => void;
	onViewSource: () => void;
	onDelete: () => void;
}

export default function EmailPanelToolbar({
	email,
	mailboxId,
	isDraftFolder,
	isSending,
	isSidecar = false,
	isFlagged = false,
	moveToFolders,
	onBack,
	onSendDraft,
	onEditDraft,
	onArchive,
	onToggleStar,
	onToggleRead,
	onMove,
	onViewSource,
	onDelete,
}: EmailPanelToolbarProps) {
	const [sheetOpen, setSheetOpen] = useState(false);
	useBackLayer(sheetOpen, () => setSheetOpen(false));
	useEffect(() => {
		if (!sheetOpen) return;
		const onKey = (e: KeyboardEvent) => {
			if (e.key === "Escape") setSheetOpen(false);
		};
		window.addEventListener("keydown", onKey);
		return () => window.removeEventListener("keydown", onKey);
	}, [sheetOpen]);

	return (
		<div className="flex h-14 items-center gap-0.5 px-1.5 shrink-0 md:h-12 md:px-4 md:border-b md:border-line">
			<ToolButton
				label="Back to list"
				icon={<ArrowLeftIcon size={20} />}
				onClick={onBack}
				className="md:hidden"
			/>

			{isDraftFolder ? (
				<div className="flex items-center gap-2 md:mr-2">
					<Button
						variant="primary"
						size="sm"
						icon={<PaperPlaneTiltIcon size={16} />}
						onClick={onSendDraft}
						loading={isSending}
					>
						{isSending ? "Sending..." : "Send"}
					</Button>
					<Button
						variant="secondary"
						size="sm"
						icon={<PencilSimpleIcon size={16} />}
						onClick={onEditDraft}
					>
						Edit
					</Button>
				</div>
			) : null}
			{email.folder_id === Folders.QUARANTINE ? (
				<Tooltip content="Release to Inbox" side="bottom" asChild>
					<Button
						variant="secondary"
						size="sm"
						icon={<ShieldCheckIcon size={16} />}
						onClick={() => onMove(Folders.INBOX)}
						className="md:mr-2"
					>
						Release
					</Button>
				</Tooltip>
			) : null}

			<div className="flex items-center gap-0.5 max-md:ml-auto">
				{onArchive && (
					<ToolButton label="Archive" icon={<ArchiveIcon size={18} />} onClick={onArchive} />
				)}
				<ToolButton label="Delete" icon={<TrashIcon size={18} />} onClick={onDelete} />
				<ToolButton
					label={email.read ? "Mark as unread" : "Mark as read"}
					icon={email.read ? <EnvelopeSimpleIcon size={18} /> : <EnvelopeOpenIcon size={18} />}
					onClick={onToggleRead}
				/>
				<ToolButton
					label={email.starred ? "Unstar" : "Star"}
					icon={
						<StarIcon
							size={18}
							weight={email.starred ? "fill" : "regular"}
							className={email.starred ? "text-suspect" : ""}
						/>
					}
					onClick={onToggleStar}
				/>
				{!isDraftFolder && mailboxId ? (
					<FollowUpButton mailboxId={mailboxId} threadId={email.thread_id ?? email.id} />
				) : null}
				<ToolButton
					label="More actions"
					icon={<DotsThreeVerticalIcon size={20} weight="bold" />}
					onClick={() => setSheetOpen((o) => !o)}
					aria-expanded={sheetOpen}
					className="md:hidden"
				/>
			</div>

			{/* Same actions, two shapes: inline icons from md up, a labelled bottom
			    sheet on phones. A click inside the sheet runs the action and
			    closes it. */}
			{sheetOpen && (
				<div
					aria-hidden
					className="md:hidden fixed inset-0 z-40 bg-black/55 pp-fade-in"
					onClick={() => setSheetOpen(false)}
				/>
			)}
			<div
				role="group"
				aria-label="More actions"
				className={
					sheetOpen
						? "max-md:fixed max-md:inset-x-0 max-md:bottom-0 max-md:z-50 max-md:max-h-[75dvh] max-md:overflow-y-auto max-md:rounded-t-2xl max-md:border-t max-md:border-line max-md:bg-raised max-md:py-2 max-md:pp-rise md:contents"
						: "max-md:hidden md:contents"
				}
			>
				<MoveToFolderMenu
					folders={moveToFolders}
					onMove={(id) => {
						setSheetOpen(false);
						onMove(id);
					}}
				/>
				<div className="contents" onClick={() => setSheetOpen(false)}>
					{!isFlagged && <div aria-hidden className="mx-1.5 hidden h-5 w-px bg-line md:block" />}
					{!isFlagged && (
						<>
							<ReportPhishButton mailboxId={mailboxId} emailId={email.id} />
							<NotPhishButton mailboxId={mailboxId} emailId={email.id} />
							{!isDraftFolder && (
								<BlockSenderButton mailboxId={mailboxId} email={email} isSidecar={isSidecar} />
							)}
						</>
					)}
					<ToolButton
						inSheet
						label="View source"
						icon={<CodeIcon size={18} />}
						onClick={onViewSource}
						className="md:ml-auto"
					/>
				</div>
			</div>
			<ToolButton
				label="Close"
				icon={<XIcon size={18} />}
				onClick={onBack}
				className="max-md:hidden"
			/>
		</div>
	);
}

/** Labelled reply actions, pinned under the conversation. */
export function ReplyBar({
	onReply,
	onReplyAll,
	onForward,
	hasUnsentReply,
}: {
	onReply: () => void;
	onReplyAll: () => void;
	onForward: () => void;
	hasUnsentReply?: boolean;
}) {
	const cls =
		"flex h-11 flex-1 items-center justify-center gap-2 whitespace-nowrap rounded-md border border-line bg-raised px-2 text-[14px] font-medium text-ink transition-colors hover:bg-paper-2 hover:border-line-strong md:h-9 md:flex-none md:px-4 md:text-[13px]";
	return (
		<div className="shrink-0 border-t border-line bg-paper pp-safe-b">
			<div className="flex items-center gap-2 px-3 py-2.5 md:px-6">
				<button type="button" onClick={onReply} className={cls}>
					<ArrowBendUpLeftIcon size={17} />
					{hasUnsentReply ? "Continue reply" : "Reply"}
				</button>
				<button type="button" onClick={onReplyAll} className={cls}>
					<ArrowBendDoubleUpLeftIcon size={17} />
					Reply all
				</button>
				<button type="button" onClick={onForward} className={cls}>
					<ArrowBendUpRightIcon size={17} />
					Forward
				</button>
			</div>
		</div>
	);
}

function MoveToFolderMenu({
	folders,
	onMove,
}: {
	folders: Folder[];
	onMove: (id: string) => void;
}) {
	const [open, setOpen] = useState(false);
	const ref = useRef<HTMLDivElement>(null);

	useEffect(() => {
		if (!open) return;
		const handler = (e: MouseEvent) => {
			if (ref.current && !ref.current.contains(e.target as Node))
				setOpen(false);
		};
		document.addEventListener("mousedown", handler);
		return () => document.removeEventListener("mousedown", handler);
	}, [open]);

	return (
		<div ref={ref} className="relative">
			<ToolButton
				inSheet
				label="Move to folder"
				icon={<FolderSimpleIcon size={18} />}
				onClick={() => setOpen((o) => !o)}
				aria-expanded={open}
				aria-controls={open ? "move-to-folder-menu" : undefined}
			/>
			{open && (
				<div
					id="move-to-folder-menu"
					className="py-1 max-md:border-y max-md:border-line max-md:bg-paper-2 md:absolute md:top-full md:left-0 md:z-50 md:mt-1 md:min-w-[200px] md:rounded-lg md:border md:border-line md:bg-raised md:shadow-[var(--shadow-pop)]"
				>
					{folders.map((f) => (
						<button
							key={f.id}
							type="button"
							className="flex w-full items-center gap-3 px-3 py-1.5 text-left text-sm text-ink transition-colors hover:bg-paper-3 max-md:h-12 max-md:pl-[52px] max-md:text-[15px]"
							onClick={() => {
								onMove(f.id);
								setOpen(false);
							}}
						>
							<span className="text-ink-3">
								<FolderIcon folderId={f.id} />
							</span>
							{f.name}
						</button>
					))}
				</div>
			)}
		</div>
	);
}
