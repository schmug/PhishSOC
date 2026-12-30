// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

/**
 * One conversation from Today as a task: what they wrote, the answer the
 * assistant suggests, and what to do about it. When only the owner can decide,
 * the draft holds two or three answers to choose from.
 */

import { Button, Input } from "@cloudflare/kumo";
import { ArrowLeftIcon, PaperPlaneTiltIcon } from "@phosphor-icons/react";
import { type FormEvent, useEffect, useRef, useState } from "react";
import { formatListDate } from "shared/dates";
import { draftedByText, parseDraftOptions, replyText, splitQuote } from "shared/draft";
import type { TodayResponse } from "shared/follow-up";
import { Folders } from "shared/folders";
import LoadError from "~/components/LoadError";
import SendRiskReasons from "~/components/SendRiskReasons";
import { isFlaggedMail } from "~/components/phishsoc/verdict";
import { useUIStore } from "~/hooks/useUIStore";
import { useFeedback } from "~/lib/feedback";
import { reasonText } from "~/lib/follow-up";
import { requiredRiskMessage, type SendRiskPreview, serverRequiredRisk } from "~/lib/send-risk-preview";
import { requestStepUpConfirmation, StepUpNoPasskeyError } from "~/lib/step-up-confirm";
import { readUnsent, type UnsentAnswer, writeUnsent } from "~/lib/unsent";
import { escapeHtml, htmlToPlainText, splitEmailList, toEmailListValue } from "~/lib/utils";
import { useDeleteEmail, useReplyToEmail, useThreadReplies } from "~/queries/emails";
import { useMailbox } from "~/queries/mailboxes";
import { useRequestDraft } from "~/queries/today";
import api from "~/services/api";
import type { Email } from "~/types";

export type TaskItem = TodayResponse["needs_you"][number];

const MAX_SHOWN = 1500;

function newest(emails: Email[]): Email | undefined {
	return emails.reduce<Email | undefined>((a, b) => (!a || Date.parse(b.date) > Date.parse(a.date) ? b : a), undefined);
}

export default function TaskPanel({
	item,
	onShowMail,
	onLater,
	onNoReply,
	onSent,
	onBack,
}: {
	item: TaskItem;
	/** Open the whole conversation. */
	onShowMail: () => void;
	onLater: () => void;
	onNoReply: () => void;
	onSent: () => void;
	onBack: () => void;
}) {
	const { data: thread, isError, refetch } = useThreadReplies(item.mailbox, item.thread_id);
	const { startCompose } = useUIStore();
	const requestDraft = useRequestDraft();
	const feedback = useFeedback();

	if (!thread) {
		return isError ? (
			<LoadError title="Couldn't open this message" onRetry={() => refetch()} secondary={{ label: "Close", onClick: onBack }} />
		) : (
			<div className="px-6 py-12 text-center text-sm text-ink-3">Loading…</div>
		);
	}

	const incoming = newest(thread.filter((e) => e.folder_id !== Folders.DRAFT && e.folder_id !== Folders.SENT));
	const draft = newest(thread.filter((e) => e.folder_id === Folders.DRAFT));
	const flagged = isFlaggedMail(incoming?.security_verdict);
	const words = incoming ? htmlToPlainText(splitQuote(incoming.body ?? "").reply).trim() : "";
	const files = incoming?.attachments?.length ?? 0;
	const answered = thread.find((e) => e.id === draft?.in_reply_to) ?? incoming;

	const ask = (instruction?: string, current?: string) =>
		incoming &&
		requestDraft.mutate(
			{ mailboxId: item.mailbox, threadId: item.thread_id, input: { emailId: incoming.id, instruction, draft: current } },
			{ onError: (e) => feedback.error(e instanceof Error ? e.message : "Couldn't write a draft.") },
		);

	return (
		<section aria-label="Task" className="flex h-full min-h-0 flex-col bg-raised">
			<header className="shrink-0 border-b border-line px-4 py-3 md:px-8 md:py-5">
				<button
					type="button"
					onClick={onBack}
					className="-ml-2 mb-1 flex h-11 items-center gap-1.5 rounded-md px-2 text-sm text-ink-2 hover:text-ink md:hidden"
				>
					<ArrowLeftIcon size={18} /> Today
				</button>
				<div className="break-words text-[13px] text-ink-3">
					{reasonText(item)}, {incoming?.sender ?? item.sender}, to {item.mailbox}
				</div>
				<h2 className="pp-serif mt-1 break-words text-[26px] leading-tight text-ink md:text-[30px]">
					{item.subject || "(no subject)"}
				</h2>
			</header>

			<div className="min-h-0 flex-1 overflow-y-auto">
				<div className="flex max-w-[900px] flex-col gap-4 px-4 py-4 md:px-8 md:py-6">
					{item.note && (
						<p className="max-w-[640px] text-sm text-ink-2">
							{item.set_by_agent ? `${item.set_by}: ` : ""}
							{item.note}
						</p>
					)}
					{item.claimed_by && (
					<p className="max-w-[640px] text-sm text-suspect">{item.claimed_by} is answering this one now.</p>
				)}
				{incoming && (
						<div className="max-w-[640px] rounded-lg bg-paper-2 px-4 pt-3 pb-1">
							{flagged ? (
								<p className="text-[15px] text-danger">The security scan flagged this mail. Open it to see why before you answer.</p>
							) : (
								<>
									<p className="whitespace-pre-line break-words text-[15px] leading-relaxed text-ink">
										{words.length > MAX_SHOWN ? `${words.slice(0, MAX_SHOWN).trimEnd()}…` : words || "(no text)"}
									</p>
									<div className="mt-2 text-[13px] text-ink-3">
										{formatListDate(incoming.date)}. The security scan let this through.
										{files > 0 && ` ${files} ${files === 1 ? "attachment" : "attachments"}.`}
									</div>
								</>
							)}
							<button type="button" onClick={onShowMail} className="h-11 text-[13px] font-medium text-accent hover:underline md:h-9">
								Show the whole mail
							</button>
						</div>
					)}

					{!incoming && (
						<div>
							<Button variant="secondary" className="max-md:h-11" onClick={onShowMail}>
								Show the whole mail
							</Button>
						</div>
					)}

					{!flagged && draft && answered && draft.created_by === "agent" && (
						<ReplyBox
							key={draft.id}
							mailboxId={item.mailbox}
							draft={draft}
							answered={answered}
							isWriting={requestDraft.isPending}
							onAsk={ask}
							onSent={onSent}
						/>
					)}
					{!flagged && draft && draft.created_by !== "agent" && (
						<div className="flex w-full max-w-[640px] flex-col gap-2 self-end rounded-lg bg-accent-tint px-4 py-3">
							<div className="text-[13px] text-accent">{draftedByText(draft) ?? "A draft you started"}</div>
							<p className="whitespace-pre-line break-words text-[15px] leading-relaxed text-ink">{replyText(draft.body ?? "")}</p>
							<div>
								<Button
									size="sm"
									variant="secondary"
									className="max-md:h-11"
									onClick={() => startCompose({ mode: "reply", originalEmail: answered, draftEmail: draft })}
								>
									Go on writing
								</Button>
							</div>
						</div>
					)}
					{!flagged && !draft && incoming && (
						<div className="flex flex-wrap gap-2">
							<Button variant="primary" className="max-md:h-11" loading={requestDraft.isPending} onClick={() => ask()}>
								{requestDraft.isPending ? "Writing…" : "Suggest an answer"}
							</Button>
							<Button
								variant="secondary"
								className="max-md:h-11"
								onClick={() => startCompose({ mode: "reply", originalEmail: incoming })}
							>
								Write it myself
							</Button>
						</div>
					)}
				</div>
			</div>

			<footer className="flex shrink-0 flex-wrap items-center gap-2 border-t border-line px-4 py-2.5 md:px-8">
				<Button variant="secondary" className="max-md:h-11" onClick={onLater}>
					Tomorrow
				</Button>
				<Button variant="ghost" className="max-md:h-11" onClick={onNoReply}>
					No reply needed
				</Button>
			</footer>
		</section>
	);
}

function ReplyBox({
	mailboxId,
	draft,
	answered,
	isWriting,
	onAsk,
	onSent,
}: {
	mailboxId: string;
	draft: Email;
	answered: Email;
	isWriting: boolean;
	onAsk: (instruction: string, current: string) => void;
	onSent: () => void;
}) {
	const choices = parseDraftOptions(draft.draft_options);
	const unsentKey = `answer:${draft.id}`;
	const [kept] = useState(() => readUnsent<UnsentAnswer>(unsentKey));
	const [picked, setPicked] = useState<number | null>(kept ? kept.picked : choices ? null : 0);
	const suggested = choices ? (picked === null ? "" : choices.options[picked].body) : replyText(draft.body ?? "");
	const [text, setText] = useState(kept?.text ?? suggested);
	const [change, setChange] = useState(kept?.change ?? "");
	const [risk, setRisk] = useState<SendRiskPreview | null>(null);
	const [phrase, setPhrase] = useState("");
	const [isSending, setIsSending] = useState(false);
	const { data: mailbox } = useMailbox(mailboxId);
	const reply = useReplyToEmail();
	const remove = useDeleteEmail();
	const feedback = useFeedback();
	const seq = useRef(0);
	const answer = useRef<HTMLDivElement>(null);
	const isSent = useRef(false);

	// Keep what the person did here through a reload.
	useEffect(() => {
		if (isSent.current) return;
		const untouched = picked === (choices ? null : 0) && text === suggested && !change;
		writeUnsent(unsentKey, untouched ? null : { picked, text, change });
	}, [unsentKey, picked, text, change]);

	// On a phone the answer opens below the fold.
	useEffect(() => {
		if (choices && picked !== null) answer.current?.scrollIntoView?.({ block: "nearest", behavior: "smooth" });
	}, [picked]);

	const recipients = splitEmailList(draft.recipient);
	const ready = picked !== null && text.trim() !== "";

	// The check, the passkey and the send must all see exactly the same message.
	const message = () => {
		const html = `<div style="white-space:pre-wrap">${escapeHtml(text.trim()).replace(/\n/g, "<br>")}</div>${splitQuote(draft.body ?? "").quote}`;
		return {
			to: toEmailListValue(recipients),
			cc: toEmailListValue(splitEmailList(draft.cc)),
			bcc: toEmailListValue(splitEmailList(draft.bcc)),
			subject: draft.subject || "(no subject)",
			html,
			text: htmlToPlainText(html),
			draft_id: draft.id,
		};
	};

	// Ask for the risk early, so the confirmation is on screen before Send.
	useEffect(() => {
		if (!ready) return;
		const mine = ++seq.current;
		const timer = setTimeout(async () => {
			try {
				const found = await api.preflightEmail(mailboxId, { ...message(), from: mailboxId, in_reply_to: answered.id });
				if (mine === seq.current) setRisk(found);
			} catch {
				// The server checks again when it sends, and says what it needs.
			}
		}, 800);
		return () => clearTimeout(timer);
	}, [ready, text, mailboxId, draft.id, answered.id]);

	const send = async () => {
		if (!mailbox || isSending || !ready) return;
		const tier = risk?.tier ?? 0;
		if (tier >= 2 && phrase.trim().toLowerCase() !== recipients[0]?.toLowerCase()) {
			feedback.error(`Type "${recipients[0]}" to confirm before sending.`);
			return;
		}
		setIsSending(true);
		const mail = message();
		try {
			const confirmationToken =
				tier >= 1
					? await requestStepUpConfirmation({
							tier,
							mailboxId,
							to: mail.to ?? "",
							cc: mail.cc,
							bcc: mail.bcc,
							subject: mail.subject,
							body: mail.html,
							attachmentIds: [],
						})
					: undefined;
			const name = mailbox.settings?.fromName || mailbox.name;
			const from = name && name !== mailbox.email ? { email: mailbox.email, name } : mailbox.email;
			await reply.mutateAsync({ mailboxId, emailId: answered.id, email: { ...mail, from }, confirmationToken });
			isSent.current = true;
			writeUnsent(unsentKey, null);
			remove.mutate({ mailboxId, id: draft.id });
			feedback.success(text.trim() === suggested.trim() ? "Sent" : "Sent. The next drafts learn from your changes.");
			onSent();
		} catch (err) {
			const required = serverRequiredRisk(err);
			if (required) setRisk(required);
			feedback.error(
				required
					? requiredRiskMessage(required)
					: err instanceof StepUpNoPasskeyError
						? "No passkey enrolled. Add one in Settings → Passkeys, then send again."
						: err instanceof Error
							? err.message
							: "Failed to send email.",
			);
		} finally {
			setIsSending(false);
		}
	};

	const submitChange = (e: FormEvent) => {
		e.preventDefault();
		if (change.trim() && !isWriting) onAsk(change.trim(), text.trim() || suggested);
	};

	return (
		<>
			{choices && (
				<div className="flex flex-col gap-2">
					<p className="max-w-[640px] text-[15px] text-ink">
						<span className="text-suspect">Your call: </span>
						{choices.question}
					</p>
					<div role="group" aria-label="Ways to answer" className="flex flex-col gap-2 xl:flex-row">
						{choices.options.map((o, i) => (
							<button
								key={o.label}
								type="button"
								aria-pressed={picked === i}
								onClick={() => {
									setPicked(i);
									setText(o.body);
								}}
								className={`min-h-11 flex-1 rounded-lg border px-3.5 py-2.5 text-left text-sm font-medium text-ink transition-colors ${
									picked === i ? "border-accent bg-accent-tint" : "border-line-strong hover:bg-paper-2"
								}`}
							>
								{o.label}
							</button>
						))}
					</div>
				</div>
			)}
			{picked !== null && (
				<div ref={answer} className="flex w-full max-w-[640px] flex-col gap-2 self-end rounded-lg bg-accent-tint px-4 py-3">
					<label htmlFor="task-reply" className="break-words text-[13px] text-accent">
						Your answer to {recipients.join(", ")}
						{draft.cc ? `, cc ${draft.cc}` : ""}
					</label>
					<div className="-mt-1 break-words text-[13px] text-ink-2">{draftedByText(draft)}</div>
					<textarea
						id="task-reply"
						value={text}
						onChange={(e) => setText(e.target.value)}
						rows={Math.max(5, text.split("\n").length + 1)}
						className="w-full resize-none border-0 bg-transparent p-0 text-[16px] leading-relaxed text-ink outline-none [field-sizing:content] md:text-[15px]"
					/>
					{risk && risk.tier >= 2 && (
						<div className="border-t border-line pt-3 [&_input]:w-full">
							<Input
								label={`Type "${recipients[0]}" to confirm`}
								type="text"
								autoCapitalize="none"
								value={phrase}
								onChange={(e) => setPhrase(e.target.value)}
							/>
							<SendRiskReasons reasons={risk.reasons} />
						</div>
					)}
					<div>
						<Button
							variant="primary"
							className="max-md:h-11"
							icon={<PaperPlaneTiltIcon size={16} />}
							loading={isSending}
							disabled={!ready || !mailbox || isSending || isWriting}
							onClick={send}
						>
							{isSending ? "Sending…" : "Approve and send"}
						</Button>
					</div>
				</div>
			)}
			<form onSubmit={submitChange} className="flex w-full max-w-[640px] items-center gap-2 self-end">
				<input
					aria-label="Tell the assistant what to change"
					placeholder={picked === null ? "Or say what to answer" : "Tell the assistant what to change"}
					value={change}
					maxLength={500}
					onChange={(e) => setChange(e.target.value)}
					className="h-11 min-w-0 flex-1 rounded-lg border border-line-strong bg-transparent px-3.5 text-[16px] text-ink outline-none placeholder:text-ink-3 focus:border-accent md:h-10 md:text-sm"
				/>
				<Button type="submit" variant="secondary" className="shrink-0 max-md:h-11" loading={isWriting} disabled={!change.trim() || isWriting}>
					{isWriting ? "Writing…" : "Redraft"}
				</Button>
			</form>
		</>
	);
}
