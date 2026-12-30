// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

/** Put the open conversation on Today, set a reminder for it, or mark it done. */

import { Button } from "@cloudflare/kumo";
import { BellRingingIcon } from "@phosphor-icons/react";
import { useEffect, useId, useRef, useState } from "react";
import { MAX_FOLLOW_UP_NOTE, type Claim, type FollowUp, type FollowUpInput } from "shared/follow-up";
import ToolButton from "~/components/email-panel/ToolButton";
import { useBackLayer } from "~/hooks/useBackLayer";
import { useFeedback } from "~/lib/feedback";
import { formatDue, reminderChoices } from "~/lib/follow-up";
import { useClearClaim, useFollowUp, useSetFollowUp } from "~/queries/today";

const ROW = "w-full rounded-md px-2 text-left text-ink hover:bg-paper-2 transition-colors max-md:py-3 max-md:text-[15px] md:py-1.5 md:text-sm";

export default function FollowUpButton({ mailboxId, threadId }: { mailboxId: string; threadId: string }) {
	const [open, setOpen] = useState(false);
	const ref = useRef<HTMLDivElement>(null);
	const menuId = useId();
	const { data, isError } = useFollowUp(mailboxId, threadId, open);

	useBackLayer(open, () => setOpen(false));
	useEffect(() => setOpen(false), [mailboxId, threadId]);
	useEffect(() => {
		if (!open) return;
		const onPointer = (e: MouseEvent) => {
			if (!ref.current?.contains(e.target as Node)) setOpen(false);
		};
		const onKey = (e: KeyboardEvent) => {
			if (e.key === "Escape") setOpen(false);
		};
		document.addEventListener("mousedown", onPointer);
		document.addEventListener("keydown", onKey);
		return () => {
			document.removeEventListener("mousedown", onPointer);
			document.removeEventListener("keydown", onKey);
		};
	}, [open]);

	return (
		<div ref={ref} className="relative">
			<ToolButton
				label="Follow up"
				icon={<BellRingingIcon size={18} />}
				onClick={() => setOpen((o) => !o)}
				aria-expanded={open}
				aria-controls={open ? menuId : undefined}
			/>
			{open && (
				<div
					aria-hidden
					className="md:hidden fixed inset-0 z-40 bg-black/55 pp-fade-in"
					onClick={() => setOpen(false)}
				/>
			)}
			{open && (
				<div
					id={menuId}
					className="z-50 border-line bg-raised p-3 max-md:fixed max-md:inset-x-0 max-md:bottom-0 max-md:max-h-[85dvh] max-md:overflow-y-auto max-md:rounded-t-2xl max-md:border-t max-md:pp-rise max-md:pb-[calc(12px+env(safe-area-inset-bottom))] md:absolute md:left-0 md:top-full md:mt-1 md:w-72 md:rounded-lg md:border md:shadow-lg"
				>
					{data || isError ? (
						<FollowUpMenu
							mailboxId={mailboxId}
							threadId={threadId}
							current={data?.followUp ?? null}
							claim={data?.claim ?? null}
							onClose={() => setOpen(false)}
						/>
					) : (
						<div className="text-sm text-ink-3">Loading…</div>
					)}
				</div>
			)}
		</div>
	);
}

function currentText(f: FollowUp): string | null {
	if (f.state === "done") return null;
	const when = f.due_at ? ` until ${formatDue(f.due_at)}` : "";
	const what = f.state === "waiting" ? `Waiting for a reply${when}` : f.due_at ? `Reminder ${formatDue(f.due_at)}` : "On your list";
	return f.set_by_agent ? `${what}, set by ${f.set_by}` : what;
}

function FollowUpMenu({
	mailboxId,
	threadId,
	current,
	claim,
	onClose,
}: {
	mailboxId: string;
	threadId: string;
	current: FollowUp | null;
	claim: Claim | null;
	onClose: () => void;
}) {
	const [note, setNote] = useState(current?.state === "done" ? "" : (current?.note ?? ""));
	const [onlyIfNoReply, setOnlyIfNoReply] = useState(current?.state === "waiting");
	const [custom, setCustom] = useState("");
	const setFollowUp = useSetFollowUp();
	const clearClaim = useClearClaim();
	const feedback = useFeedback();
	const status = current && currentText(current);

	const save = (input: Omit<FollowUpInput, "note">, message: string) =>
		setFollowUp.mutate(
			{ mailboxId, threadId, input: { ...input, note } },
			{
				onSuccess: () => {
					feedback.success(message);
					onClose();
				},
				onError: () => feedback.error("Couldn't save the follow-up."),
			},
		);
	const remind = (at: Date) =>
		save(
			{ state: onlyIfNoReply ? "waiting" : "todo", dueAt: at.toISOString() },
			`Back on Today ${formatDue(at.toISOString())}.`,
		);

	return (
		<fieldset disabled={setFollowUp.isPending} className="flex flex-col gap-1">
			{claim && (
				<div className="mb-1 flex items-center justify-between gap-2 border-b border-line px-2 pb-2 text-sm text-ink">
					<span className="min-w-0">
						{claim.expires_at
							? `${claim.agent} is answering, until ${formatDue(claim.expires_at)}`
							: `${claim.agent} wrote an answer that waits for your approval`}
					</span>
					{claim.expires_at && <Button
						size="sm"
						variant="secondary"
						className="shrink-0 max-md:h-11"
						disabled={clearClaim.isPending}
						onClick={() =>
							clearClaim.mutate(
								{ mailboxId, threadId },
								{
									onSuccess: () => feedback.success("Any agent can answer this now."),
									onError: () => feedback.error("Couldn't free the conversation."),
								},
							)
						}
					>
						Free it
					</Button>}
				</div>
			)}
			{status && <div className="px-2 pb-1 text-xs text-ink-3">{status}</div>}
			<input
				type="text"
				value={note}
				maxLength={MAX_FOLLOW_UP_NOTE}
				onChange={(e) => setNote(e.target.value)}
				placeholder="Note (optional)"
				aria-label="Note"
				className="mb-1 w-full rounded-md border border-line bg-paper px-2 py-1.5 text-base text-ink placeholder:text-ink-3 md:text-sm"
			/>
			<button type="button" className={ROW} onClick={() => save({ state: "todo" }, "Added to Today.")}>
				Add to Today
			</button>
			<div className="my-1 h-px bg-line" />
			<div className="px-2 text-xs font-medium text-ink-3">Remind me</div>
			{reminderChoices().map((c) => (
				<button key={c.label} type="button" className={`${ROW} flex justify-between gap-3`} onClick={() => remind(c.at)}>
					{c.label}
					<span className="text-ink-3">{formatDue(c.at.toISOString())}</span>
				</button>
			))}
			<div className="flex items-center gap-2 px-2 py-1">
				<input
					type="datetime-local"
					value={custom}
					onChange={(e) => setCustom(e.target.value)}
					aria-label="Date and time"
					className="min-w-0 flex-1 rounded-md border border-line bg-paper px-2 py-1 text-base text-ink md:text-sm"
				/>
				<Button size="sm" variant="secondary" disabled={!custom} onClick={() => remind(new Date(custom))}>
					Set
				</Button>
			</div>
			<label className="flex items-center gap-2 px-2 py-1.5 text-sm text-ink">
				<input type="checkbox" checked={onlyIfNoReply} onChange={(e) => setOnlyIfNoReply(e.target.checked)} />
				Only if they haven't replied
			</label>
			<div className="my-1 h-px bg-line" />
			<button type="button" className={ROW} onClick={() => save({ state: "done" }, "Marked done.")}>
				Done
			</button>
		</fieldset>
	);
}
