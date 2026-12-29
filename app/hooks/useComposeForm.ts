// Copyright (c) 2026 Cloudflare, Inc.
// Licensed under the Apache 2.0 license found in the LICENSE file or at:
//     https://opensource.org/licenses/Apache-2.0

import { type FormEvent, useEffect, useMemo, useRef, useState } from "react";
import { useFeedback } from "~/lib/feedback";
import {
	buildQuotedReplyBlock,
	escapeHtml,
	formatComposeDate,
	getSignatureBlock,
	htmlToPlainText,
	splitEmailList,
	stripHtml,
	toEmailListValue,
} from "~/lib/utils";
import { useDeleteEmail, useForwardEmail, useReplyToEmail, useSaveDraft, useSendEmail } from "~/queries/emails";
import { useMailbox } from "~/queries/mailboxes";
import { useUIStore } from "~/hooks/useUIStore";
import { readUnsent, unsentKey, type UnsentFields, writeUnsent } from "~/lib/unsent";
import api from "~/services/api";
import { requestStepUpConfirmation, StepUpNoPasskeyError } from "~/lib/step-up-confirm";
import { requiredRiskMessage, serverRequiredRisk } from "~/lib/send-risk-preview";

function appendUniqueAddress(
	addresses: string[],
	seen: Set<string>,
	address: string,
	exclude?: string,
) {
	const trimmed = address.trim();
	if (!trimmed) return;

	const normalized = trimmed.toLowerCase();
	if (normalized === exclude || seen.has(normalized)) return;

	seen.add(normalized);
	addresses.push(trimmed);
}

type ComposeFormFields = UnsentFields;

/** What the person would miss if it were lost. The editor rewrites markup and
 *  spacing when it loads a message, so neither counts. */
function fingerprint(f: ComposeFormFields): string {
	const text = htmlToPlainText(f.body).replace(/\s+/g, "");
	return JSON.stringify([f.to, f.cc, f.bcc, f.subject, text]);
}

const EMPTY_FIELDS: ComposeFormFields = {
	to: "",
	cc: "",
	bcc: "",
	showCcBcc: false,
	subject: "",
	body: "",
};

function getPrefixedSubject(subject: string, prefix: "Re" | "Fwd") {
	const expectedPrefix = `${prefix}: `;
	return subject.startsWith(expectedPrefix)
		? subject
		: `${expectedPrefix}${subject}`;
}

function buildForwardBody(
	original: NonNullable<ReturnType<typeof useUIStore.getState>["composeOptions"]["originalEmail"]>,
	sigBlock: string,
) {
	const safeSender = escapeHtml(original.sender);
	const safeSubject = escapeHtml(original.subject);
	const safeBody = escapeHtml(stripHtml(original.body || "")).replace(/\n/g, "<br>");

	return `<p><br></p>${sigBlock ? `${sigBlock}<br>` : ""}<div style="border: 1px solid #ddd; padding: 1em; background-color: #f9f9f9; margin: 1em 0;"><strong>Forwarded message:</strong><br><strong>From:</strong> ${safeSender}<br><strong>Date:</strong> ${formatComposeDate(original.date)}<br><strong>Subject:</strong> ${safeSubject}<br><br>${safeBody}</div>`;
}

function buildReplyAllFields(
	original: NonNullable<ReturnType<typeof useUIStore.getState>["composeOptions"]["originalEmail"]>,
	selfAddress?: string,
) {
	const toRecipients: string[] = [];
	const toSeen = new Set<string>();
	appendUniqueAddress(toRecipients, toSeen, original.sender, selfAddress);

	for (const recipient of splitEmailList(original.recipient)) {
		appendUniqueAddress(toRecipients, toSeen, recipient, selfAddress);
	}

	const ccRecipients: string[] = [];
	const ccSeen = new Set<string>();
	for (const recipient of splitEmailList(original.cc)) {
		const normalized = recipient.toLowerCase();
		if (
			normalized === selfAddress ||
			toSeen.has(normalized) ||
			ccSeen.has(normalized)
		) {
			continue;
		}
		ccSeen.add(normalized);
		ccRecipients.push(recipient);
	}

	return {
		to: toRecipients.join(", "),
		cc: ccRecipients.join(", "),
		showCcBcc: ccRecipients.length > 0,
	};
}

function buildInitialComposeFields(
	composeOptions: ReturnType<typeof useUIStore.getState>["composeOptions"],
	mailboxEmail: string | undefined,
	sigBlock: string,
): ComposeFormFields {
	const { draftEmail: draft, originalEmail: original, mode } = composeOptions;

	if (draft) {
		return {
			to: draft.recipient || "",
			cc: draft.cc || "",
			bcc: draft.bcc || "",
			showCcBcc: Boolean(draft.cc || draft.bcc),
			subject: draft.subject || "",
			body: draft.body || "",
		};
	}

	if (!original) {
		return {
			...EMPTY_FIELDS,
			body: sigBlock ? `<p><br></p>${sigBlock}` : "",
		};
	}

	if (mode === "reply") {
		return {
			...EMPTY_FIELDS,
			to: original.sender,
			subject: getPrefixedSubject(original.subject, "Re"),
			body: `<p><br></p>${sigBlock ? `${sigBlock}<br>` : ""}${buildQuotedReplyBlock(original.date, original.sender, original.body || "")}`,
		};
	}

	if (mode === "reply-all") {
		const recipients = buildReplyAllFields(original, mailboxEmail?.toLowerCase());
		return {
			...EMPTY_FIELDS,
			...recipients,
			subject: getPrefixedSubject(original.subject, "Re"),
			body: `<p><br></p>${sigBlock ? `${sigBlock}<br>` : ""}${buildQuotedReplyBlock(original.date, original.sender, original.body || "")}`,
		};
	}

	if (mode === "forward") {
		return {
			...EMPTY_FIELDS,
			subject: getPrefixedSubject(original.subject, "Fwd"),
			body: buildForwardBody(original, sigBlock),
		};
	}

	return {
		...EMPTY_FIELDS,
		body: sigBlock ? `<p><br></p>${sigBlock}` : "",
	};
}

export function useComposeForm(
	mailboxId?: string,
	_folder?: string,
	/** Keep typed text in this tab until it is sent, saved or discarded. */
	{ keepUnsent = false }: { keepUnsent?: boolean } = {},
) {
	const feedback = useFeedback();
	const { composeOptions, closePanel, closeCompose, startCompose } = useUIStore();
	const { data: currentMailbox } = useMailbox(mailboxId);
	const sendEmailMutation = useSendEmail();
	const saveDraftMutation = useSaveDraft();
	const replyMutation = useReplyToEmail();
	const forwardMutation = useForwardEmail();
	const deleteEmailMutation = useDeleteEmail();

	const [to, setTo] = useState("");
	const [cc, setCc] = useState("");
	const [bcc, setBcc] = useState("");
	const [showCcBcc, setShowCcBcc] = useState(false);
	const [subject, setSubject] = useState("");
	const [body, setBody] = useState("");
	const [error, setError] = useState<string | null>(null);
	const [isSavingDraft, setIsSavingDraft] = useState(false);
	const [isSending, setIsSending] = useState(false);
	const [preflight, setPreflight] = useState<{ tier: 0 | 1 | 2; reasons: string[] } | null>(null);
	const [isPreflighting, setIsPreflighting] = useState(false);
	const [confirmPhrase, setConfirmPhrase] = useState("");
	const lastInitializedOptionsRef = useRef<typeof composeOptions | null>(null);
	// Signature and body as last initialized, so a later signature change can
	// be applied without clobbering what the user typed.
	const lastInitRef = useRef<{ sig: string; body: string } | null>(null);
	const latestSubjectRef = useRef(subject);
	const latestBodyRef = useRef(body);
	const lastPreflightRecipientsRef = useRef("");
	const preflightSeqRef = useRef(0);
	const isDraftEdit = !!composeOptions.draftEmail;
	/** Saving replaces the stored draft, so a second save must name the new one. */
	const savedDraftIdRef = useRef<string | null>(null);
	/** The untouched form, the slot it belongs to, and whether it was edited here. */
	const unsentRef = useRef({ key: "", baseline: "", loaded: "", isLoaded: false, edited: false });

	const formTitle = useMemo(() => {
		if (isDraftEdit) return "Edit Draft";
		switch (composeOptions.mode) { case "reply": return "Reply"; case "reply-all": return "Reply All"; case "forward": return "Forward"; default: return "New Message"; }
	}, [composeOptions.mode, isDraftEdit]);

	const sigBlock = useMemo(() => getSignatureBlock(currentMailbox?.settings), [currentMailbox]);

	useEffect(() => {
		if (lastInitializedOptionsRef.current === composeOptions) return;
		lastInitializedOptionsRef.current = composeOptions;

		const initialFields = buildInitialComposeFields(
			composeOptions,
			currentMailbox?.email,
			sigBlock,
		);
		const key = unsentKey(composeOptions);
		const fields = (keepUnsent && readUnsent(key)) || initialFields;
		unsentRef.current = {
			key,
			baseline: fingerprint(initialFields),
			loaded: fingerprint(fields),
			isLoaded: false,
			edited: false,
		};
		savedDraftIdRef.current = null;
		setError(null);
		setTo(fields.to);
		setCc(fields.cc);
		setBcc(fields.bcc);
		setShowCcBcc(fields.showCcBcc);
		setSubject(fields.subject);
		setBody(fields.body);
		lastInitRef.current = { sig: sigBlock, body: initialFields.body };
		setPreflight(null);
		setConfirmPhrase("");
	}, [composeOptions, currentMailbox?.email, sigBlock, keepUnsent]);

	// The sending mailbox can change after init (the /inbox From picker, or the
	// mailbox query resolving late). Swap in its signature without touching
	// to/cc/bcc/subject: rebuild an untouched body, or replace the old block
	// when it is still verbatim. Once the editor has rewritten the markup the
	// old block can't be found, and the body is left as the user sees it.
	useEffect(() => {
		const init = lastInitRef.current;
		if (!init || init.sig === sigBlock || composeOptions.draftEmail) return;
		const current = latestBodyRef.current;
		let next = current;
		if (current === init.body) {
			const fresh = buildInitialComposeFields(composeOptions, currentMailbox?.email, sigBlock);
			next = fresh.body;
			unsentRef.current.baseline = fingerprint(fresh);
			unsentRef.current.loaded = unsentRef.current.baseline;
			unsentRef.current.isLoaded = false;
		} else if (init.sig && current.includes(init.sig)) {
			next = current.replace(init.sig, sigBlock);
		}
		lastInitRef.current = { sig: sigBlock, body: current === init.body ? next : init.body };
		if (next !== current) setBody(next);
	}, [sigBlock, composeOptions, currentMailbox?.email]);

	useEffect(() => {
		if (!keepUnsent) return;
		const unsent = unsentRef.current;
		const fields = { to, cc, bcc, showCcBcc, subject, body };
		const now = fingerprint(fields);
		// Fields change one render after the options do. Until the new ones are in,
		// this is the previous message's text and must not be filed under this one.
		if (!unsent.isLoaded) {
			unsent.isLoaded = now === unsent.loaded;
			return;
		}
		if (now !== unsent.loaded) unsent.edited = true;
		writeUnsent(unsent.key, now !== unsent.baseline ? fields : null);
	}, [keepUnsent, to, cc, bcc, showCcBcc, subject, body]);

	// Every toast gives `feedback` a new identity, so as a dependency it would run
	// this cleanup, and post a toast, each time one appears.
	const feedbackRef = useRef(feedback);
	feedbackRef.current = feedback;
	useEffect(() => {
		if (!keepUnsent) return;
		return () => {
			const { key, edited } = unsentRef.current;
			if (!edited || !readUnsent(key)) return;
			feedbackRef.current.info(
				key === "new"
					? "Message kept. Tap Compose to go on."
					: "Reply kept. Open it again to go on.",
			);
		};
	}, [keepUnsent]);

	const forgetUnsent = () => {
		writeUnsent(unsentRef.current.key, null);
		unsentRef.current.edited = false;
	};

	const handleDiscard = () => {
		const { key } = unsentRef.current;
		const kept = readUnsent(key);
		const options = composeOptions;
		const selected = useUIStore.getState().selectedEmailId;
		forgetUnsent();
		closeCompose();
		if (!kept) return;
		feedback.undo("Discarded", () => {
			writeUnsent(key, kept);
			// Only reopen where the person still is; otherwise it waits in its slot.
			if (useUIStore.getState().selectedEmailId === selected) startCompose(options);
		});
	};

	useEffect(() => { latestSubjectRef.current = subject; }, [subject]);
	useEffect(() => { latestBodyRef.current = body; }, [body]);

	useEffect(() => {
		if (!mailboxId || !to.trim()) {
			setPreflight(null);
			return;
		}
		// The message a reply/forward will be sent against — the same id
		// handleSend routes to /reply or /forward — so the preview sees the
		// flagged-thread rule the send gate applies.
		const mode = composeOptions.mode;
		const originalId = composeOptions.originalEmail?.id || composeOptions.draftEmail?.in_reply_to;
		const inReplyTo = (mode === "reply" || mode === "reply-all" || mode === "forward") && originalId
			? originalId
			: undefined;
		// Recipient changes preview quickly. Body and subject edits wait for a
		// pause in typing: they re-run the server's AI check of the text, whose
		// cached verdict the send gate reuses instead of waiting on the model.
		const recipientsKey = [mailboxId, to, cc, bcc].join("\n");
		const delay = recipientsKey === lastPreflightRecipientsRef.current ? 1500 : 600;
		lastPreflightRecipientsRef.current = recipientsKey;
		const timer = setTimeout(async () => {
			// A slow earlier preview must not overwrite a newer one.
			const seq = ++preflightSeqRef.current;
			setIsPreflighting(true);
			try {
				// Normalise the same way the send path does so the live risk
				// preview validates the exact payload the send will use — a
				// multi-address Cc/Bcc must be sent as an array, not a raw
				// comma-joined string (which fails per-address email validation).
				// `html` is what the gate classifies (links included); `text`
				// keeps the request valid for an empty editor.
				const result = await api.preflightEmail(mailboxId, {
					to: toEmailListValue(splitEmailList(to)),
					cc: toEmailListValue(splitEmailList(cc)),
					bcc: toEmailListValue(splitEmailList(bcc)),
					from: mailboxId,
					subject: latestSubjectRef.current || ".",
					html: latestBodyRef.current || undefined,
					text: htmlToPlainText(latestBodyRef.current) || " ",
					draft_id: composeOptions.draftEmail?.id,
					in_reply_to: inReplyTo,
				});
				if (seq === preflightSeqRef.current) setPreflight(result);
			} catch {
				console.warn("[preflight] network error, defaulting to Tier 0");
				if (seq === preflightSeqRef.current) setPreflight(null);
			} finally {
				if (seq === preflightSeqRef.current) setIsPreflighting(false);
			}
		}, delay);
		return () => clearTimeout(timer);
	}, [to, cc, bcc, mailboxId, subject, body]);

	const handleSaveDraft = async () => {
		if (!mailboxId || isSending) return; setIsSavingDraft(true); setError(null);
		try {
			const saved = (await saveDraftMutation.mutateAsync({ mailboxId, draft: {
				to,
				cc: cc || undefined,
				bcc: bcc || undefined,
				subject,
				body,
				in_reply_to: composeOptions.originalEmail?.id || composeOptions.draftEmail?.in_reply_to || undefined,
				thread_id: composeOptions.originalEmail?.thread_id || composeOptions.draftEmail?.thread_id || undefined,
				draft_id: savedDraftIdRef.current || composeOptions.draftEmail?.id || undefined,
			} })) as { id?: string } | undefined;
			savedDraftIdRef.current = saved?.id ?? null;
			unsentRef.current.baseline = fingerprint({ to, cc, bcc, showCcBcc, subject, body });
			unsentRef.current.loaded = unsentRef.current.baseline;
			forgetUnsent();
			feedback.success("Draft saved!");
		}
		catch (err: unknown) {
			const message = (err instanceof Error ? err.message : null) || "Failed to save draft.";
			setError(message);
			feedback.error(message);
		}
		finally { setIsSavingDraft(false); }
	};

	const handleSend = async (e: FormEvent, onClose: () => void) => {
		e.preventDefault(); if (isSending) return; setError(null);
		if (!currentMailbox || !mailboxId) { setError("No mailbox selected."); return; }
		const toRecipients = splitEmailList(to);
		if (toRecipients.length === 0) { setError("Add a To: recipient."); return; }

		const sendTier = preflight?.tier ?? 0;
		if (sendTier >= 2) {
			const primaryRecipient = toRecipients[0].trim().toLowerCase();
			if (confirmPhrase.trim().toLowerCase() !== primaryRecipient) {
				setError(`Type "${toRecipients[0]}" to confirm before sending.`);
				return;
			}
		}
		const ccRecipients = splitEmailList(cc); const bccRecipients = splitEmailList(bcc);
		const fromName = currentMailbox.settings?.fromName || currentMailbox.name;
		const from = fromName && fromName !== currentMailbox.email ? { email: currentMailbox.email, name: fromName } : currentMailbox.email;
		const draftId = savedDraftIdRef.current ?? composeOptions.draftEmail?.id;
		const mode = composeOptions.mode;
		const originalId = composeOptions.originalEmail?.id || composeOptions.draftEmail?.in_reply_to;
		const emailData = {
			to: toEmailListValue(toRecipients),
			cc: toEmailListValue(ccRecipients),
			bcc: toEmailListValue(bccRecipients),
			from,
			subject,
			html: body,
			text: htmlToPlainText(body),
			draft_id: draftId,
		};
		setIsSending(true);
		try {
			let confirmationToken: string | undefined;
			if (sendTier >= 1) {
				// Tier ≥1: step-up confirm. The payload MUST be the exact
				// values the send will use (server binds the one-shot token to
				// SHA-256 of {to, subject, body, attachmentIds}); derive both
				// from this single emailData object and never re-normalize.
				feedback.info("Verifying step-up authentication…");
				confirmationToken = await requestStepUpConfirmation({
					tier: sendTier,
					mailboxId,
					to: emailData.to ?? toEmailListValue(toRecipients) ?? "",
					cc: emailData.cc,
					bcc: emailData.bcc,
					subject: emailData.subject,
					body: emailData.html || emailData.text || "",
					attachmentIds: [],
				});
			}
			feedback.info("Sending email...");
			if ((mode === "reply" || mode === "reply-all") && originalId) await replyMutation.mutateAsync({ mailboxId, emailId: originalId, email: emailData, confirmationToken });
			else if (mode === "forward" && originalId) await forwardMutation.mutateAsync({ mailboxId, emailId: originalId, email: emailData, confirmationToken });
			else await sendEmailMutation.mutateAsync({ mailboxId, email: emailData, confirmationToken });
			if (draftId) deleteEmailMutation.mutate({ mailboxId, id: draftId });
			feedback.success("Email sent!");
			forgetUnsent();
			onClose();
		} catch (err: unknown) {
			// The gate wanted a higher tier than this send stepped up for:
			// adopt its verdict so the next attempt asks for the right one.
			const required = serverRequiredRisk(err);
			if (required) {
				setPreflight(required);
				const message = requiredRiskMessage(required);
				setError(message); feedback.error(message);
				return;
			}
			const message = err instanceof StepUpNoPasskeyError
				? "No passkey enrolled. Add one in Settings → Passkeys, then send again."
				: (err instanceof Error ? err.message : null) || "Failed to send email.";
			setError(message); feedback.error(message);
		}
		finally { setIsSending(false); }
	};

	return { to, setTo, cc, setCc, bcc, setBcc, showCcBcc, setShowCcBcc, subject, setSubject, body, setBody, error, setError, isSavingDraft, isSending, preflight, isPreflighting, confirmPhrase, setConfirmPhrase, formTitle, handleSaveDraft, handleSend, handleDiscard, closeCompose, closePanel };
}
