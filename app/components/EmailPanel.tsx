// Copyright (c) 2026 Cloudflare, Inc.
// Licensed under the Apache 2.0 license found in the LICENSE file or at:
//     https://opensource.org/licenses/Apache-2.0

import { Input } from "@cloudflare/kumo";
import { useEffect, useMemo, useRef, useState } from "react";
import { useParams } from "react-router";
import { Folders } from "shared/folders";
import EmailPanelDialogs from "~/components/email-panel/EmailPanelDialogs";
import EmailPanelHeader from "~/components/email-panel/EmailPanelHeader";
import EmailPanelToolbar, { ReplyBar } from "~/components/email-panel/EmailPanelToolbar";
import SingleMessageView from "~/components/email-panel/SingleMessageView";
import ThreadMessage from "~/components/email-panel/ThreadMessage";
import { useFeedback } from "~/lib/feedback";
import { requestStepUpConfirmation, StepUpNoPasskeyError } from "~/lib/step-up-confirm";
import { requiredRiskMessage, serverRequiredRisk } from "~/lib/send-risk-preview";
import SendRiskReasons from "~/components/SendRiskReasons";
import { htmlToPlainText, splitEmailList, toEmailListValue } from "~/lib/utils";
import api from "~/services/api";
import {
	useDeleteEmail,
	useEmail,
	useMoveEmail,
	useReplyToEmail,
	useSendEmail,
	useThreadReplies,
	useUpdateEmail,
} from "~/queries/emails";
import { useFolders } from "~/queries/folders";
import { useMailbox } from "~/queries/mailboxes";
import { useMoveConversation } from "~/hooks/useMoveConversation";
import { useUIStore } from "~/hooks/useUIStore";
import type { Email, Folder, Mailbox } from "~/types";

function EmailPanelSkeleton() {
	return (
		<div className="h-full animate-pulse bg-raised p-5 space-y-4">
			<div className="h-5 w-2/3 rounded bg-paper-3" />
			<div className="flex items-center gap-3">
				<div className="w-10 h-10 rounded-full bg-paper-3" />
				<div className="space-y-2 flex-1">
					<div className="h-3 w-40 rounded bg-paper-3" />
					<div className="h-2.5 w-24 rounded bg-paper-3" />
				</div>
			</div>
			<div className="space-y-2 pt-4">
				<div className="h-2.5 w-full rounded bg-paper-3" />
				<div className="h-2.5 w-5/6 rounded bg-paper-3" />
				<div className="h-2.5 w-4/6 rounded bg-paper-3" />
				<div className="h-2.5 w-3/4 rounded bg-paper-3" />
			</div>
		</div>
	);
}

export default function EmailPanel({
	emailId,
	mailboxId: mailboxIdProp,
	folder: folderProp,
}: {
	emailId: string;
	/** Overrides :mailboxId — set by /inbox, which has no route param. */
	mailboxId?: string;
	folder?: string;
}) {
	const params = useParams<{ mailboxId: string; folder: string }>();
	const mailboxId = mailboxIdProp ?? params.mailboxId;
	const folder = folderProp ?? params.folder;
	const { data: email } = useEmail(mailboxId, emailId) as { data?: Email };
	const { data: threadRepliesRaw } = useThreadReplies(
		mailboxId,
		email?.thread_id,
	) as {
		data?: Email[];
	};
	const updateEmail = useUpdateEmail();
	const deleteEmailMut = useDeleteEmail();
	const moveEmailMut = useMoveEmail();
	const sendEmailMut = useSendEmail();
	const replyMut = useReplyToEmail();
	const { data: folders = [] } = useFolders(mailboxId) as { data?: Folder[] };
	const { data: currentMailbox } = useMailbox(mailboxId) as {
		data?: Mailbox;
	};
	const { closePanel, startCompose, isComposing } = useUIStore();
	const moveConversation = useMoveConversation();
	const feedback = useFeedback();
	const [isSending, setIsSending] = useState(false);
	const [draftPreflight, setDraftPreflight] = useState<{
		tier: 0 | 1 | 2;
		reasons: string[];
	} | null>(null);
	const [confirmPhrase, setConfirmPhrase] = useState("");
	const [sourceViewEmail, setSourceViewEmail] = useState<Email | null>(null);
	const [expandedMessages, setExpandedMessages] = useState<Set<string>>(
		new Set(),
	);
	const [previewImage, setPreviewImage] = useState<{
		url: string;
		filename: string;
	} | null>(null);
	const isDraftFolder = folder === Folders.DRAFT;

	const threadReplies = useMemo(() => {
		if (!threadRepliesRaw || !email) return [];
		return threadRepliesRaw.filter((e) => e.id !== email.id);
	}, [threadRepliesRaw, email]);

	const allMessages = useMemo(() => {
		if (!email) return [];
		// ⚡ Bolt: Optimize sorting by replacing `new Date(b.date).getTime()` with
		// `Date.parse(b.date)`, avoiding the creation of new Date objects on every
		// render for every thread reply comparison.
		return [email, ...threadReplies].sort(
			(a, b) => Date.parse(b.date) - Date.parse(a.date),
		);
	}, [email, threadReplies]);

	// Open the newest message once per conversation. The replies can arrive after
	// the message itself, so wait for them; later refetches must not undo what the
	// person expanded or collapsed.
	const expandedFor = useRef<string | null>(null);
	useEffect(() => {
		if (!email || allMessages.length < 2 || expandedFor.current === email.id) return;
		expandedFor.current = email.id;
		setExpandedMessages(new Set([allMessages[0].id]));
	}, [email, allMessages]);

	const toggleExpand = (msgId: string) => {
		setExpandedMessages((prev) => {
			const next = new Set(prev);
			if (next.has(msgId)) next.delete(msgId);
			else next.add(msgId);
			return next;
		});
	};

	const draftMessageIds = useMemo(() => {
		const ids = new Set<string>();
		for (const msg of allMessages) {
			if (msg.folder_id === Folders.DRAFT) ids.add(msg.id);
			else if (isDraftFolder && msg.id === emailId) ids.add(msg.id);
		}
		return ids;
	}, [allMessages, isDraftFolder, emailId]);

	const lastReceivedMessage = useMemo(() => {
		const ce = currentMailbox?.email;
		const received = allMessages.filter(
			(msg) => !draftMessageIds.has(msg.id) && msg.sender !== ce,
		);
		if (received.length > 0) return received[0];
		const nonDrafts = allMessages.filter((msg) => !draftMessageIds.has(msg.id));
		return nonDrafts.length > 0 ? nonDrafts[0] : email;
	}, [allMessages, draftMessageIds, currentMailbox?.email, email]);

	const moveToFolders = useMemo(() => {
		const cur = folder || email?.folder_id;
		return folders.filter((f) => f.id !== cur);
	}, [folders, folder, email?.folder_id]);

	useEffect(() => {
		if (!isDraftFolder || !mailboxId || !email?.recipient) {
			setDraftPreflight(null);
			return;
		}
		const timer = setTimeout(async () => {
			try {
				const result = await api.preflightEmail(mailboxId, {
					to: email.recipient!,
					from: mailboxId,
					subject: email.subject || ".",
					html: email.body || undefined,
					text: htmlToPlainText(email.body || "") || " ",
					draft_id: email.id,
					in_reply_to: email.in_reply_to || undefined,
				});
				setDraftPreflight(result);
			} catch {
				setDraftPreflight(null);
			}
		}, 600);
		return () => clearTimeout(timer);
	}, [
		isDraftFolder,
		mailboxId,
		email?.id,
		email?.recipient,
		email?.subject,
		email?.body,
	]);

	if (!email) return <EmailPanelSkeleton />;

	const draftSendTier = draftPreflight?.tier ?? 0;
	const draftPrimaryRecipient = email.recipient
		? splitEmailList(email.recipient)[0]?.trim()
		: "";

	const toggleStar = () => {
		if (mailboxId)
			updateEmail.mutate(
				{ mailboxId, id: email.id, data: { starred: !email.starred } },
				{ onError: () => feedback.error("Couldn't update email.") },
			);
	};
	const handleMove = (folderId: string) => {
		if (mailboxId) {
			moveEmailMut.mutate(
				{ mailboxId, id: email.id, folderId },
				{ onError: () => feedback.error("Couldn't move email.") },
			);
			closePanel();
		}
	};
	const currentFolder = folder || email.folder_id || Folders.INBOX;
	const canArchive = !isDraftFolder && currentFolder !== Folders.ARCHIVE;
	const handleArchive = () => {
		if (!mailboxId) return;
		moveConversation({
			mailboxId,
			email,
			from: email.folder_id || currentFolder,
			to: Folders.ARCHIVE,
			done: "Archived",
		});
		closePanel();
	};
	const handleDelete = () => {
		if (mailboxId) {
			if (!window.confirm("Are you sure you want to delete this email?"))
				return;
			deleteEmailMut.mutate(
				{ mailboxId, id: email.id },
				{ onError: () => feedback.error("Couldn't delete email.") },
			);
			closePanel();
		}
	};

	const handleEditDraft = (draftMsg?: Email) => {
		const target = draftMsg || email;
		if (target.in_reply_to) {
			startCompose({
				mode: "reply",
				originalEmail: allMessages.find((msg) => msg.id === target.in_reply_to),
				draftEmail: target,
			});
		} else {
			startCompose({
				mode: "new",
				originalEmail: undefined,
				draftEmail: target,
			});
		}
	};

	const handleDeleteDraft = async (draftMsg?: Email) => {
		const target = draftMsg || email;
		if (!mailboxId) return;
		if (!window.confirm("Discard this draft?")) return;
		deleteEmailMut.mutate(
			{ mailboxId, id: target.id },
			{ onError: () => feedback.error("Couldn't delete email.") },
		);
		feedback.info("Draft discarded");
		if (target.id === emailId) closePanel();
	};

	const handleSendDraft = async (draftMsg?: Email) => {
		let target = draftMsg || email;
		if (!mailboxId || !currentMailbox) return;
		setIsSending(true);
		try {
			if (!target.recipient || !target.subject) {
				try {
					const fresh = (await api.getEmail(mailboxId, target.id)) as Email;
					if (fresh) target = fresh;
				} catch {}
			}
			if (!target.recipient) {
				feedback.error("Cannot send: no recipient set on this draft.");
				return;
			}
			const toRecipients = splitEmailList(target.recipient);
			if (toRecipients.length === 0) {
				feedback.error("Cannot send: no valid recipient set on this draft.");
				return;
			}
			const fromName = currentMailbox.settings?.fromName || currentMailbox.name;
			const from =
				fromName && fromName !== currentMailbox.email
					? { email: currentMailbox.email, name: fromName }
					: currentMailbox.email;
			const originalEmail = target.in_reply_to
				? allMessages.find((msg) => msg.id === target.in_reply_to)
				: undefined;
			const emailData = {
				to: toEmailListValue(toRecipients),
				cc: toEmailListValue(splitEmailList(target.cc)),
				bcc: toEmailListValue(splitEmailList(target.bcc)),
				from,
				subject: target.subject || "(no subject)",
				html: target.body || "",
				text: target.body ? htmlToPlainText(target.body) : "",
				draft_id: target.id,
			};
			let sendTier: 0 | 1 | 2 = 0;
			try {
				const preflight = await api.preflightEmail(mailboxId, {
					to: target.recipient,
					cc: emailData.cc,
					bcc: emailData.bcc,
					from: mailboxId,
					subject: emailData.subject,
					html: emailData.html || undefined,
					text: htmlToPlainText(emailData.html) || " ",
					draft_id: target.id,
					// Same original the /reply route below classifies against.
					in_reply_to: originalEmail?.id,
				});
				sendTier = preflight.tier;
				// Keep the confirm-phrase input in step with the tier enforced.
				if (isDraftFolder) setDraftPreflight(preflight);
			} catch {
				// Network error — fall through as Tier 0, matching composer policy.
			}
			if (sendTier >= 2) {
				const primary = toRecipients[0]?.trim().toLowerCase();
				if (confirmPhrase.trim().toLowerCase() !== primary) {
					feedback.error(
						`Type "${toRecipients[0]}" to confirm before sending.`,
					);
					return;
				}
			}
			let confirmationToken: string | undefined;
			if (sendTier >= 1) {
				feedback.info("Verifying step-up authentication…");
				confirmationToken = await requestStepUpConfirmation({
					tier: sendTier,
					mailboxId,
					to: emailData.to ?? "",
					cc: emailData.cc,
					bcc: emailData.bcc,
					subject: emailData.subject,
					body: emailData.html || emailData.text || "",
					attachmentIds: [],
				});
			}
			if (originalEmail)
				await replyMut.mutateAsync({
					mailboxId,
					emailId: originalEmail.id,
					email: emailData,
					confirmationToken,
				});
			else
				await sendEmailMut.mutateAsync({
					mailboxId,
					email: emailData,
					confirmationToken,
				});
			await deleteEmailMut.mutateAsync({ mailboxId, id: target.id });
			feedback.success("Email sent!");
			if (isDraftFolder) closePanel();
		} catch (err) {
			const required = serverRequiredRisk(err);
			if (required && isDraftFolder) setDraftPreflight(required);
			const message = required
				? requiredRiskMessage(required)
				: err instanceof StepUpNoPasskeyError
					? "No passkey enrolled. Add one in Settings → Passkeys, then send again."
					: (err instanceof Error ? err.message : null) || "Failed to send email.";
			feedback.error(message);
		} finally {
			setIsSending(false);
		}
	};

	const hasThread = allMessages.length > 1;

	return (
		<div className="flex flex-col h-full bg-raised">
			{isDraftFolder && draftSendTier >= 2 && draftPrimaryRecipient ? (
				<div className="px-4 py-2 border-b border-line shrink-0">
					<Input
						label={`Type "${draftPrimaryRecipient}" to confirm`}
						type="text"
						size="sm"
						value={confirmPhrase}
						onChange={(e) => setConfirmPhrase(e.target.value)}
						data-testid="draft-confirm-phrase-input"
					/>
					<SendRiskReasons reasons={draftPreflight?.reasons} />
				</div>
			) : null}
			<EmailPanelToolbar
				email={email}
				mailboxId={mailboxId}
				isDraftFolder={isDraftFolder}
				isSending={isSending}
				isSidecar={Boolean(currentMailbox?.sidecar || currentMailbox?.settings?.sidecar)}
				moveToFolders={moveToFolders}
				onBack={closePanel}
				onSendDraft={() => handleSendDraft()}
				onEditDraft={() => handleEditDraft()}
				onArchive={canArchive ? handleArchive : undefined}
				onToggleStar={toggleStar}
				onToggleRead={() => {
					if (mailboxId) {
						updateEmail.mutate(
							{
								mailboxId,
								id: email.id,
								data: { read: !email.read },
							},
							{ onError: () => feedback.error("Couldn't update email.") },
						);
					}
				}}
				onMove={handleMove}
				onViewSource={() => setSourceViewEmail(email)}
				onDelete={handleDelete}
			/>

			<div className="flex-1 overflow-y-auto">
				<EmailPanelHeader
					subject={email.subject}
					messageCount={allMessages.length}
					showThreadCount={hasThread}
				/>
				{hasThread ? (
					allMessages.map((msg, idx) => {
						const isDraft = draftMessageIds.has(msg.id);
						return (
							<ThreadMessage
								key={msg.id}
								email={msg}
								mailboxId={mailboxId}
								mailboxEmail={currentMailbox?.email}
								isLast={idx === allMessages.length - 1}
								isDraft={isDraft}
								isSending={isDraft ? isSending : false}
								isExpanded={expandedMessages.has(msg.id)}
								onToggleExpand={() => toggleExpand(msg.id)}
								onSendDraft={isDraft ? () => handleSendDraft(msg) : undefined}
								onEditDraft={isDraft ? () => handleEditDraft(msg) : undefined}
								onDeleteDraft={
									isDraft ? () => handleDeleteDraft(msg) : undefined
								}
								onViewSource={() => setSourceViewEmail(msg)}
								onPreviewImage={(url, filename) =>
									setPreviewImage({ url, filename })
								}
							/>
						);
					})
				) : (
					<SingleMessageView
						email={email}
						mailboxId={mailboxId}
						onPreviewImage={(url, filename) =>
							setPreviewImage({ url, filename })
						}
					/>
				)}
			</div>

			{!isDraftFolder && !isComposing && (
				<ReplyBar
					onReply={() => startCompose({ mode: "reply", originalEmail: lastReceivedMessage })}
					onReplyAll={() =>
						startCompose({ mode: "reply-all", originalEmail: lastReceivedMessage })
					}
					onForward={() => startCompose({ mode: "forward", originalEmail: email })}
				/>
			)}

			<EmailPanelDialogs
				sourceViewEmail={sourceViewEmail}
				previewImage={previewImage}
				onCloseSource={() => setSourceViewEmail(null)}
				onClosePreview={() => setPreviewImage(null)}
			/>
		</div>
	);
}
