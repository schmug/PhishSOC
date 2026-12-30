// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

/**
 * One conversation row in a mail list. Shared by the per-mailbox folder list
 * (app/routes/email-list.tsx) and the unified /inbox (app/routes/unified-inbox.tsx).
 * Callers own the mutations; this component only renders and forwards clicks.
 */

import { Button, Tooltip } from "@cloudflare/kumo";
import {
	ArchiveIcon,
	ArrowBendUpLeftIcon,
	EnvelopeOpenIcon,
	EnvelopeSimpleIcon,
	ShieldWarningIcon,
	StarIcon,
	TrashIcon,
} from "@phosphor-icons/react";
import { formatListDate } from "shared/dates";
import { aiAuthor, shortAiAuthor } from "shared/draft";
import { Folders } from "shared/folders";
import SenderAvatar from "~/components/SenderAvatar";
import VerdictPill from "~/components/phishsoc/VerdictPill";
import { verdictActionToPill } from "~/components/phishsoc/verdict";
import { SWIPE_COMMIT, useSwipe } from "~/hooks/useSwipe";
import { intentLabel } from "shared/intent";
import { formatParticipants, getSnippetText } from "~/lib/utils";
import { parseVerdict, type Email } from "~/types";

function EmailVerdictPill({ email }: { email: Pick<Email, "security_verdict"> }) {
	const verdict = parseVerdict(email.security_verdict);
	const pill = verdictActionToPill(verdict?.action, verdict?.scan_failed);
	if (!pill || !verdict) return null;
	const icon = <ShieldWarningIcon size={12} weight="fill" />;
	return (
		<VerdictPill tone={pill.tone} icon={icon} title={verdict.explanation}>
			{pill.label}
		</VerdictPill>
	);
}

/** Thread-aware unread check: threaded rows carry thread_unread_count. */
export function hasUnread(email: Email): boolean {
	if (email.thread_unread_count !== undefined) {
		return email.thread_unread_count > 0;
	}
	return !email.read;
}

export interface EmailListRowProps {
	email: Email;
	isSelected: boolean;
	/** Unified inbox only: owning mailbox address rendered as a chip. */
	mailboxLabel?: string;
	onOpen: () => void;
	onToggleStar: () => void;
	onToggleRead: () => void;
	onDelete: () => void;
	/** Omitted where archiving makes no sense (Archive itself, Drafts). */
	onArchive?: () => void;
}

export default function EmailListRow({
	email,
	isSelected,
	mailboxLabel,
	onOpen,
	onToggleStar,
	onToggleRead,
	onDelete,
	onArchive,
}: EmailListRowProps) {
	const snippet = getSnippetText(email.snippet);
	const unread = hasUnread(email);
	const { dx, handlers } = useSwipe({ onRight: onArchive, onLeft: onToggleRead });
	const flagged = verdictActionToPill(parseVerdict(email.security_verdict)?.action);
	// The list shows short names, which is how spoofed senders hide. When one
	// address wrote the whole conversation there is room for its domain too.
	const domain =
		!email.participants || !email.participants.includes(",") ? email.sender.split("@")[1] : undefined;
	// Flagged mail shows its warning only, and a plain message needs no label.
	const intent = flagged || email.intent === "personal" ? null : intentLabel(email.intent);
	const author = email.folder_id === Folders.DRAFT ? aiAuthor(email) : null;
	const draftAuthor = { drafted_by: email.draft_author };
	const hasMeta =
		!!mailboxLabel || !!author || !!email.has_draft || !!email.needs_reply || !!flagged || !!intent;

	return (
		<div className="relative overflow-hidden border-b border-line" {...handlers}>
			{dx !== 0 && <SwipeHint dx={dx} read={!unread} />}
		<div
			role="button"
			data-row
			tabIndex={0}
			aria-current={isSelected || undefined}
			style={dx ? { transform: `translateX(${dx}px)` } : undefined}
			onClick={onOpen}
			onKeyDown={(e) => {
				if (e.target !== e.currentTarget) return;
				if (e.key === "Enter" || e.key === " ") {
					e.preventDefault();
					onOpen();
				}
			}}
			className={`group relative flex w-full touch-pan-y cursor-pointer select-none items-start gap-3 py-3 pl-4 pr-3 text-left transition-colors focus-visible:-outline-offset-2 @3xl:items-center @3xl:py-2 @3xl:pl-5 ${
				isSelected ? "bg-paper-3" : unread ? "bg-raised hover:bg-paper-2" : "bg-paper hover:bg-paper-2"
			}`}
		>
			{unread && (
				<span aria-hidden className="absolute inset-y-0 left-0 w-[3px] bg-accent" />
			)}
			<SenderAvatar sender={email.sender} flagged={flagged?.tone} />

			{/* Narrow: name and time, subject, preview, labels. Wide: one line. */}
			<div className="grid min-w-0 flex-1 grid-cols-[minmax(0,1fr)_auto] gap-x-3 @3xl:grid-cols-[232px_minmax(0,1fr)_auto_auto] @3xl:items-center">
				<div className="flex min-w-0 items-baseline gap-1.5 text-[15px] @3xl:text-[14px]">
					<span
						className={`truncate text-ink ${domain ? "shrink-0 max-w-[75%]" : ""} ${unread ? "font-semibold" : ""}`}
					>
						{formatParticipants(email)}
					</span>
					{domain && (
						<span className="min-w-0 truncate text-[13px] text-ink-3">@{domain}</span>
					)}
					{(email.thread_count ?? 1) > 1 && (
						<span className="shrink-0 text-[12px] text-ink-3 tabular-nums">
							{email.thread_count}
						</span>
					)}
				</div>
				<span
					className={`shrink-0 self-baseline text-right text-[12px] tabular-nums @3xl:order-3 @3xl:col-start-4 @3xl:w-[62px] @3xl:self-center ${unread ? "font-medium text-accent" : "text-ink-3"}`}
				>
					{formatListDate(email.date)}
				</span>
				<div className="col-span-2 flex items-end gap-1 @3xl:order-1 @3xl:col-span-1 @3xl:items-center">
					<div className="min-w-0 flex-1 text-[14px] leading-[1.4] @3xl:flex @3xl:gap-2">
						<div
							className={`truncate @3xl:shrink-0 @3xl:max-w-[70%] ${unread ? "font-medium text-ink" : "text-ink-2"}`}
						>
							{email.subject}
						</div>
						{snippet && <div className="min-w-0 truncate text-ink-3">{snippet}</div>}
					</div>
					<button
						type="button"
						className="-my-2 -mr-2 flex h-11 w-11 shrink-0 cursor-pointer items-center justify-center rounded-full border-0 bg-transparent @3xl:order-first @3xl:my-0 @3xl:mr-1 @3xl:h-8 @3xl:w-8"
						aria-label={email.starred ? "Unstar message" : "Star message"}
						onClick={(e) => {
							e.preventDefault();
							e.stopPropagation();
							onToggleStar();
						}}
					>
						<StarIcon
							size={18}
							weight={email.starred ? "fill" : "regular"}
							className={email.starred ? "text-suspect" : "text-ink-4 hover:text-suspect"}
						/>
					</button>
				</div>
				{hasMeta && (
					<div className="col-span-2 mt-1.5 flex min-w-0 items-center gap-2 @3xl:order-2 @3xl:col-span-1 @3xl:col-start-3 @3xl:mt-0 @3xl:max-w-[340px]">
						<EmailVerdictPill email={email} />
						{intent && <span className="shrink-0 text-[12px] text-ink-2">{intent}</span>}
						{author && (
							<span data-testid="row-author" title={`Drafted by ${author}`} className="min-w-0 truncate text-[12px] text-ink-2">
								By {author}
							</span>
						)}
						{email.has_draft && (
							<span title={aiAuthor(draftAuthor) ?? undefined} className="max-w-[70%] shrink-0 truncate text-[12px] text-ink-2">
								<span className="font-medium text-accent">Draft</span>
								{email.draft_author && ` by ${shortAiAuthor(draftAuthor)}`}
							</span>
						)}
						{email.needs_reply && !email.has_draft && (
							<span className="inline-flex shrink-0 items-center gap-1 text-[12px] font-medium text-ink-2">
								<ArrowBendUpLeftIcon size={13} weight="bold" className="text-accent" />
								Needs reply
							</span>
						)}
						{mailboxLabel && (
							<span
								data-testid="row-mailbox"
								title={mailboxLabel}
								className="min-w-0 truncate text-[12px] text-ink-3"
							>
								{mailboxLabel}
							</span>
						)}
					</div>
				)}
			</div>

			{/* Row actions for a mouse or keyboard. Touch uses the open message. */}
			<div className="absolute right-2 top-1/2 hidden @3xl:right-[84px] -translate-y-1/2 items-center gap-0.5 rounded-md border border-line bg-raised p-0.5 shadow-[var(--shadow-2)] group-hover:flex group-focus-within:pointer-fine:flex">
				{onArchive && (
					<RowAction label="Archive" icon={<ArchiveIcon size={16} />} onClick={onArchive} />
				)}
				<RowAction
					label={email.read ? "Mark unread" : "Mark read"}
					icon={email.read ? <EnvelopeSimpleIcon size={16} /> : <EnvelopeOpenIcon size={16} />}
					onClick={onToggleRead}
				/>
				<RowAction label="Delete" icon={<TrashIcon size={16} />} onClick={onDelete} />
			</div>
		</div>
		</div>
	);
}

/** What letting go would do, on the strip the row uncovers. */
function SwipeHint({ dx, read }: { dx: number; read: boolean }) {
	const armed = Math.abs(dx) >= SWIPE_COMMIT;
	const right = dx > 0;
	const Icon = right ? ArchiveIcon : read ? EnvelopeSimpleIcon : EnvelopeOpenIcon;
	return (
		<div
			aria-hidden
			className={`absolute inset-0 flex items-center gap-2 px-6 text-[14px] font-medium transition-colors ${
				right ? "" : "flex-row-reverse"
			} ${armed ? "bg-accent-fill text-white" : "bg-paper-3 text-ink-2"}`}
		>
			<Icon size={22} />
			{right ? "Archive" : read ? "Unread" : "Read"}
		</div>
	);
}

function RowAction({
	label,
	icon,
	onClick,
}: { label: string; icon: React.ReactNode; onClick: () => void }) {
	return (
		<Tooltip content={label} asChild>
			<Button
				variant="ghost"
				shape="square"
				size="sm"
				icon={icon}
				onClick={(e) => {
					e.preventDefault();
					e.stopPropagation();
					onClick();
				}}
				aria-label={label}
			/>
		</Tooltip>
	);
}

/** Placeholder rows while the first page loads. */
export function EmailListSkeleton() {
	return (
		<div className="animate-pulse">
			{Array.from({ length: 8 }).map((_, i) => (
				<div key={i} className="flex items-start gap-3 border-b border-line px-4 py-3.5">
					<div className="h-10 w-10 shrink-0 rounded-full bg-paper-3" />
					<div className="flex-1 space-y-2.5 pt-0.5">
						<div className="flex justify-between gap-6">
							<div className="h-3 w-32 rounded bg-paper-3" />
							<div className="h-3 w-12 rounded bg-paper-3" />
						</div>
						<div className="h-3 w-4/5 rounded bg-paper-3" />
						<div className="h-3 w-3/5 rounded bg-paper-2" />
					</div>
				</div>
			))}
		</div>
	);
}
