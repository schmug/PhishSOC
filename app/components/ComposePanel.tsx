// Copyright (c) 2026 Cloudflare, Inc.
// Licensed under the Apache 2.0 license found in the LICENSE file or at:
//     https://opensource.org/licenses/Apache-2.0

import { Banner, Button, Input } from "@cloudflare/kumo";
import {
	PaperPlaneTiltIcon,
	ShieldWarningIcon,
	XIcon,
} from "@phosphor-icons/react";
import { type ReactNode, useEffect, useRef, useState } from "react";
import { useParams } from "react-router";
import { useComposeForm } from "~/hooks/useComposeForm";
import { useUIStore } from "~/hooks/useUIStore";
import { isFlaggedMail, isUnscannedMail } from "~/components/phishsoc/verdict";
import { writeLastFrom } from "~/lib/compose-from";
import RichTextEditor from "./RichTextEditor";
import SendRiskReasons from "./SendRiskReasons";

export interface ComposeFromPicker {
	/** Mailboxes the operator may send from (inbox-navigable, including ones hidden from All inboxes). */
	options: Array<{ id: string; email: string }>;
	/** Pre-selected mailbox id, or null to force a choice. */
	defaultId: string | null;
}

export interface ComposePanelProps {
	/** Overrides :mailboxId — set by /inbox, which has no route param. */
	mailboxId?: string;
	folder?: string;
	/** /inbox only: From picker for a new message. Ignored for replies, forwards and draft edits. */
	fromPicker?: ComposeFromPicker;
}

export default function ComposePanel({
	mailboxId: mailboxIdProp,
	folder: folderProp,
	fromPicker,
}: ComposePanelProps = {}) {
	const params = useParams<{ mailboxId: string; folder: string }>();
	const { composeOptions } = useUIStore();
	const showFromPicker = !!fromPicker && composeOptions.mode === "new" && !composeOptions.draftEmail;
	const [fromId, setFromId] = useState<string | null>(fromPicker?.defaultId ?? null);
	// A default outside the options (deep link to a sidecar mailbox, list not
	// loaded yet) would render the first option while sending from another
	// mailbox. Treat it as unpicked.
	const pickedFromId = fromId && fromPicker?.options.some((o) => o.id === fromId) ? fromId : null;
	const mailboxId = showFromPicker ? (pickedFromId ?? undefined) : (mailboxIdProp ?? params.mailboxId);
	const folder = folderProp ?? params.folder;
	const fromMissing = showFromPicker && !pickedFromId;

	const {
		to,
		setTo,
		cc,
		setCc,
		bcc,
		setBcc,
		showCcBcc,
		setShowCcBcc,
		subject,
		setSubject,
		body,
		setBody,
		error,
		isSavingDraft,
		isSending,
		preflight,
		confirmPhrase,
		setConfirmPhrase,
		formTitle,
		handleSaveDraft,
		handleSend,
		handleDiscard,
		closeCompose,
		closePanel,
	} = useComposeForm(mailboxId, folder, { keepUnsent: true });

	// A reply starts in the text, everything else at the first empty field.
	const isReply = composeOptions.mode === "reply" || composeOptions.mode === "reply-all";
	const startsInBody = isReply || !!composeOptions.draftEmail;
	const toRef = useRef<HTMLInputElement>(null);
	useEffect(() => {
		if (!startsInBody) toRef.current?.focus();
	}, [startsInBody, composeOptions]);

	const original = composeOptions.originalEmail;
	const isFlagged = isReply && isFlaggedMail(original?.security_verdict);

	const sendTier = preflight?.tier ?? 0;
	const sendLabel =
		sendTier === 2
			? "Send (verify)"
			: sendTier === 1
				? "Send (re-auth)"
				: "Send";
	const sendTestId =
		sendTier === 2
			? "send-button-tier2"
			: sendTier === 1
				? "send-button-tier1"
				: "send-button-tier0";
	const primaryRecipient = to.split(/[,;]/)[0].trim();

	return (
		<form
			onSubmit={(e) => handleSend(e, closePanel)}
			className="flex flex-col h-full bg-raised"
		>
			<div className="flex h-14 md:h-12 items-center gap-2 px-1.5 border-b border-line shrink-0 md:px-6">
				<button
					type="button"
					onClick={closeCompose}
					disabled={isSending}
					aria-label="Close compose"
					className="flex h-11 w-11 shrink-0 items-center justify-center rounded-md text-ink-2 transition-colors hover:bg-paper-3 hover:text-ink md:order-last md:h-8 md:w-8"
				>
					<XIcon size={20} />
				</button>
				<h2 className="min-w-0 flex-1 truncate text-[16px] md:text-[15px] font-semibold text-ink">
					{formTitle}
				</h2>
			</div>

			<div className="flex flex-1 min-h-0 flex-col overflow-y-auto">
				{error && (
					<div className="px-4 pt-3 md:px-6">
						<Banner variant="error" text={error} />
					</div>
				)}

				{isFlagged && (
					<div
						role="note"
						className="flex shrink-0 items-start gap-2.5 border-b border-danger/40 bg-danger-tint px-4 py-2.5 text-[13px] leading-snug text-ink md:px-6"
					>
						<ShieldWarningIcon size={18} weight="fill" className="mt-px shrink-0 text-danger" />
						<span>
							<b className="font-semibold">
								{isUnscannedMail(original?.security_verdict)
									? "This mail was not scanned."
									: "You are answering flagged mail."}
							</b>{" "}
							A reply tells the
							sender this address is read. Send no passwords, codes or payment details.
						</span>
					</div>
				)}

				{showFromPicker && fromPicker && (
					<Row id="compose-from" label="From">
						<select
							id="compose-from"
							value={pickedFromId ?? ""}
							onChange={(e) => {
								const v = e.target.value || null;
								setFromId(v);
								if (v) writeLastFrom(v);
							}}
							className={`${FIELD} -ml-1`}
						>
							<option value="" disabled>
								Choose a mailbox…
							</option>
							{fromPicker.options.map((o) => (
								<option key={o.id} value={o.id}>
									{o.email}
								</option>
							))}
						</select>
					</Row>
				)}
				<Row id="compose-to" label="To">
					<input
						ref={toRef}
						id="compose-to"
						type="text"
						inputMode="email"
						autoCapitalize="none"
						autoCorrect="off"
						placeholder="recipient@example.com"
						value={to}
						onChange={(e) => setTo(e.target.value)}
						required
						className={FIELD}
					/>
					{!showCcBcc && (
						<button
							type="button"
							onClick={() => setShowCcBcc(true)}
							className="-mr-2 h-11 md:h-9 shrink-0 px-2 text-[13px] font-medium text-ink-3 hover:text-ink"
						>
							CC / BCC
						</button>
					)}
				</Row>
				{showCcBcc && (
					<>
						<Row id="compose-cc" label="CC">
							<input
								id="compose-cc"
								type="text"
								inputMode="email"
								autoCapitalize="none"
								value={cc}
								onChange={(e) => setCc(e.target.value)}
								placeholder="Separate addresses with commas"
								className={FIELD}
							/>
						</Row>
						<Row id="compose-bcc" label="BCC">
							<input
								id="compose-bcc"
								type="text"
								inputMode="email"
								autoCapitalize="none"
								value={bcc}
								onChange={(e) => setBcc(e.target.value)}
								placeholder="Separate addresses with commas"
								className={FIELD}
							/>
						</Row>
					</>
				)}
				<Row id="compose-subject" label="Subject">
					<input
						id="compose-subject"
						type="text"
						placeholder="Email subject"
						value={subject}
						onChange={(e) => setSubject(e.target.value)}
						required
						className={`${FIELD} font-medium`}
					/>
				</Row>

				<div className="flex min-h-[220px] flex-1 flex-col">
					<RichTextEditor value={body} onChange={setBody} autoFocus={startsInBody} />
				</div>
				<div className="px-4 empty:hidden md:px-6">
					<SendRiskReasons reasons={preflight?.reasons} />
				</div>
				{sendTier >= 2 && (
					<div className="px-4 pb-3 pt-2 md:px-6 [&_input]:w-full">
						<Input
							label={`Type "${primaryRecipient}" to confirm`}
							type="text"
							value={confirmPhrase}
							onChange={(e) => setConfirmPhrase(e.target.value)}
							data-testid="confirm-phrase-input"
						/>
					</div>
				)}
			</div>

			<div className="shrink-0 border-t border-line pp-safe-b">
				<div className="flex items-center gap-2 px-3 py-2.5 md:px-6">
					<Button
						type="button"
						variant="ghost"
						onClick={handleDiscard}
						disabled={isSending}
						className="max-md:h-11 mr-auto"
					>
						Discard
					</Button>
					<Button
						type="button"
						variant="secondary"
						loading={isSavingDraft}
						disabled={isSending || fromMissing}
						onClick={handleSaveDraft}
						className="max-md:h-11"
					>
						{isSavingDraft ? "Saving..." : "Save as Draft"}
					</Button>
					<Button
						type="submit"
						variant="primary"
						loading={isSending}
						disabled={isSavingDraft || isSending || fromMissing}
						icon={<PaperPlaneTiltIcon size={16} />}
						data-testid={sendTestId}
						className="max-md:h-11 max-md:px-5"
					>
						{isSending ? "Sending..." : sendLabel}
					</Button>
				</div>
			</div>
		</form>
	);
}

const FIELD =
	"h-11 md:h-10 min-w-0 flex-1 border-0 bg-transparent text-[14px] text-ink outline-none placeholder:text-ink-4";

/** One header line: the whole row reads as the field, so it needs no box. */
function Row({ id, label, children }: { id: string; label: string; children: ReactNode }) {
	return (
		<div className="mx-4 flex shrink-0 items-center gap-2 border-b border-line focus-within:border-accent md:mx-6">
			<label htmlFor={id} className="w-[60px] shrink-0 text-[14px] text-ink-3">
				{label}
			</label>
			{children}
		</div>
	);
}
