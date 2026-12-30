// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

/**
 * Today (/today): what needs the person, over every mailbox they can see, and
 * what agents did in the last day. Agents work from the same list through the
 * MCP tools list_follow_ups and set_follow_up.
 */

import { Banner, Button } from "@cloudflare/kumo";
import { ArrowLeftIcon } from "@phosphor-icons/react";
import { type ReactNode, useEffect, useState } from "react";
import { Link, useLocation } from "react-router";
import type { FollowUpInput, TodayResponse } from "shared/follow-up";
import { formatListDate } from "shared/dates";
import EmailPanel from "~/components/EmailPanel";
import MailboxSplitView from "~/components/MailboxSplitView";
import TaskPanel from "~/components/TaskPanel";
import Shell from "~/components/phishsoc/Shell";
import VerdictPill from "~/components/phishsoc/VerdictPill";
import { type PaneState, useBackLayer } from "~/hooks/useBackLayer";
import { useRememberOpen } from "~/hooks/useRememberOpen";
import { useUIStore } from "~/hooks/useUIStore";
import { useFeedback } from "~/lib/feedback";
import { actionText, groupActions, morningIn, reasonText } from "~/lib/follow-up";
import { useSetFollowUp, useToday, useUndoAgentActions } from "~/queries/today";

type Item = TodayResponse["needs_you"][number];

function Section({ title, count, children }: { title: string; count?: number; children: ReactNode }) {
	return (
		<section>
			<h2 className="px-4 pt-5 pb-2 text-xs font-medium text-ink-3 md:px-6">
				{title}
				{count !== undefined && <span className="ml-1.5 tabular-nums">{count}</span>}
			</h2>
			<ul className="border-t border-line">{children}</ul>
		</section>
	);
}

export default function TodayRoute() {
	const { selectedEmailId, isComposing, selectEmail, closePanel } = useUIStore();
	const [mailboxId, setMailboxId] = useState<string | null>(null);
	const { data, isError } = useToday();
	const setFollowUp = useSetFollowUp();
	const undo = useUndoAgentActions();
	const feedback = useFeedback();

	// A selection made on another page belongs to that page's mailbox.
	const reopen = (useLocation().state as PaneState | null)?.open;
	useEffect(() => {
		closePanel();
		if (!reopen) return;
		setMailboxId(reopen.mailboxId);
		selectEmail(reopen.emailId);
	}, [closePanel]);
	useRememberOpen(mailboxId, selectedEmailId);

	// Kept while it is open, so new mail or a refresh doesn't drop a half-written answer.
	const [task, setTask] = useState<Item | null>(null);
	const [showMail, setShowMail] = useState(false);
	useBackLayer(showMail && selectedEmailId !== null, () => setShowMail(false));
	const items = data ? [...data.needs_you, ...data.later] : [];
	const same = (a: Item, b: Item) => a.mailbox === b.mailbox && a.thread_id === b.thread_id;
	const opened =
		selectedEmailId === null
			? null
			: task && task.email_id === selectedEmailId && task.mailbox === mailboxId
				? task
				: (items.find((i) => i.email_id === selectedEmailId && i.mailbox === mailboxId) ?? null);

	const open = (item: Item) => {
		setTask(item);
		setShowMail(false);
		setMailboxId(item.mailbox);
		selectEmail(item.email_id);
	};
	/** Go on to the next person when this one is dealt with. */
	const openNext = (after: Item) => {
		const list = data?.needs_you ?? [];
		const at = list.findIndex((i) => same(i, after));
		const next = list[at + 1] ?? list.find((i) => !same(i, after));
		if (next) open(next);
		else closePanel();
	};
	const save = (item: Item, input: FollowUpInput, onSuccess?: () => void) =>
		setFollowUp.mutate(
			{ mailboxId: item.mailbox, threadId: item.thread_id, input },
			{ onSuccess, onError: () => feedback.error("Couldn't save the follow-up.") },
		);
	const change = (item: Item, input: FollowUpInput) => {
		save(item, input, () =>
			feedback.undo(input.state === "done" ? "Done" : "Back tomorrow at 9 AM", () =>
				save(item, { state: "todo", dueAt: null }),
			),
		);
		if (opened && same(opened, item)) openNext(item);
	};
	const snooze = (item: Item) => change(item, { state: "todo", dueAt: morningIn(1).toISOString() });
	const finish = (item: Item) => change(item, { state: "done" });

	const row = (item: Item, later: boolean) => (
		<li
			key={`${item.mailbox}:${item.thread_id}`}
			className={`flex flex-wrap items-center gap-x-3 gap-y-1 border-b border-line px-4 py-3 md:px-6 ${
				opened && same(opened, item) ? "bg-paper-3" : "hover:bg-paper-2"
			}`}
		>
			<button type="button" onClick={() => open(item)} className="min-w-0 flex-1 basis-56 text-left">
				<div className="flex items-center gap-2">
					<span className="truncate text-sm font-medium text-ink">{item.sender}</span>
					<VerdictPill tone={later ? "muted" : item.reason === "replied" ? "accent" : "info"}>{reasonText(item)}</VerdictPill>
					{item.has_draft && (
						<span className={`shrink-0 text-xs font-medium ${item.has_choice ? "text-suspect" : "text-safe"}`}>
							{item.has_choice ? "Pick an answer" : "Reply ready"}
						</span>
					)}
					<span className="ml-auto shrink-0 text-xs text-ink-3">{!later && item.date ? formatListDate(item.date) : ""}</span>
				</div>
				<div className="truncate text-sm text-ink">{item.subject || "(no subject)"}</div>
				{item.note && (
					<div className="text-sm text-ink-2">
						{item.set_by_agent ? `${item.set_by}: ` : ""}
						{item.note}
					</div>
				)}
				<div className="truncate text-xs text-ink-3">
					{item.mailbox}
					{item.claimed_by && `, ${item.claimed_by} is answering`}
				</div>
			</button>
			<div className="flex shrink-0 gap-1">
				{!later && (
					<Button
						size="sm"
						variant="ghost"
						className="max-md:h-11"
						onClick={() => snooze(item)}
					>
						Tomorrow
					</Button>
				)}
				<Button size="sm" variant="secondary" className="max-md:h-11" onClick={() => finish(item)}>
					Done
				</Button>
			</div>
		</li>
	);

	const clear = data && data.needs_you.length === 0 && data.approvals.length === 0;

	return (
		<Shell>
			<MailboxSplitView
				selectedEmailId={selectedEmailId}
				isComposing={isComposing}
				mailboxId={mailboxId ?? undefined}
				panel={
					opened ? (
						<>
							{/* Stays mounted under the mail, so a half-written answer is still there after. */}
							<div className={showMail ? "hidden" : "h-full"}>
								<TaskPanel
									key={`${opened.mailbox}:${opened.thread_id}`}
									item={opened}
									onShowMail={() => setShowMail(true)}
									onLater={() => snooze(opened)}
									onNoReply={() => finish(opened)}
									onSent={() => openNext(opened)}
									onBack={closePanel}
								/>
							</div>
							{showMail && (
								<div className="flex h-full flex-col">
									<button
										type="button"
										onClick={() => setShowMail(false)}
										className="flex h-11 shrink-0 items-center gap-1.5 border-b border-line bg-raised px-4 text-sm text-ink-2 hover:text-ink md:px-6"
									>
										<ArrowLeftIcon size={16} /> Back to the answer
									</button>
									<div className="min-h-0 flex-1">
										<EmailPanel emailId={opened.email_id} mailboxId={opened.mailbox} />
									</div>
								</div>
							)}
						</>
					) : undefined
				}
			>
				<div className="flex h-12 shrink-0 items-center justify-between gap-3 px-4 md:h-16 md:border-b md:border-line md:px-6">
					<h1 className="pp-serif truncate text-[26px] leading-none text-ink">Today</h1>
					{data && (
						<Link to="/inbox" className="text-sm text-accent hover:underline">
							{data.unread} unread
						</Link>
					)}
				</div>
				<div className="flex-1 overflow-y-auto pb-8">
					{isError && (
						<div className="px-4 pt-3 md:px-6">
							<Banner variant="error" text="Couldn't load Today. It tries again every minute." />
						</div>
					)}
					{data && data.failed.length > 0 && (
						<div className="px-4 pt-3 md:px-6">
							<Banner variant="error" text={`Didn't load: ${data.failed.join(", ")}`} />
						</div>
					)}
					{!data && !isError && <div className="px-6 py-12 text-center text-sm text-ink-3">Loading…</div>}
					{clear && (
						<div className="px-6 py-12 text-center text-sm text-ink-3">
							<div className="font-medium text-ink">Nothing needs you</div>
							<div className="mt-1">People who want an answer, reminders and approvals show up here.</div>
						</div>
					)}
					{data && data.approvals.length > 0 && (
						<Section title="Approve before it sends" count={data.approvals.length}>
							{data.approvals.map((a) => (
								<li key={a.id} className="border-b border-line">
									<Link
										to={`/mailbox/${encodeURIComponent(a.mailbox)}/send-requests/${encodeURIComponent(a.id)}`}
										className="block px-4 py-3 hover:bg-paper-2 md:px-6"
									>
										<div className="truncate text-sm text-ink">{a.subject || "(no subject)"}</div>
										<div className="truncate text-xs text-ink-3">
											From {a.mailbox} to {a.to.join(", ")}
										</div>
									</Link>
								</li>
							))}
						</Section>
					)}
					{data && data.needs_you.length > 0 && (
						<Section title="Needs you" count={data.needs_you.length}>
							{data.needs_you.map((i) => row(i, false))}
						</Section>
					)}
					{data && data.later.length > 0 && (
						<Section title="Later" count={data.later.length}>
							{data.later.map((i) => row(i, true))}
						</Section>
					)}
					{data && data.actions.length > 0 && (
						<Section title="What your agents did in the last 24 hours">
							{groupActions(data.actions).map((group) => {
								const [a] = group;
								const undoable = group.filter((g) => g.can_undo);
								return (
									<li key={`${a.mailbox}:${a.id}`} className="flex items-center gap-3 border-b border-line px-4 py-2 md:px-6">
										<div className="min-w-0 flex-1">
											<div className={`truncate text-sm ${a.undone ? "text-ink-3 line-through" : "text-ink"}`}>
												{actionText(group)}
											</div>
											<div className="truncate text-xs text-ink-3">
												{a.actor}, {formatListDate(a.at)}
												{group.every((g) => g.mailbox === a.mailbox) ? `, ${a.mailbox}` : ""}
											</div>
										</div>
										{undoable.length > 0 && (
											<Button
												size="sm"
												variant="ghost"
												className="max-md:h-11"
												disabled={undo.isPending}
												onClick={() =>
													undo.mutate(undoable, {
														onError: (e) => feedback.error(e instanceof Error ? e.message : "Couldn't undo that."),
													})
												}
											>
												Undo
											</Button>
										)}
									</li>
								);
							})}
						</Section>
					)}
				</div>
			</MailboxSplitView>
		</Shell>
	);
}
