// Copyright (c) 2026 Cloudflare, Inc.
// Licensed under the Apache 2.0 license found in the LICENSE file or at:
//     https://opensource.org/licenses/Apache-2.0

import { Input } from "@cloudflare/kumo";
import { useEffect, useMemo, useRef, useState } from "react";
import { useParams } from "react-router";
import { parseDraftOptions } from "shared/draft";
import { Folders } from "shared/folders";
import EmailPanelDialogs from "~/components/email-panel/EmailPanelDialogs";
import EmailPanelHeader from "~/components/email-panel/EmailPanelHeader";
import EmailPanelToolbar, { ReplyBar } from "~/components/email-panel/EmailPanelToolbar";
import SingleMessageView from "~/components/email-panel/SingleMessageView";
import ThreadMessage from "~/components/email-panel/ThreadMessage";
import SecurityVerdictPanel from "~/components/email-panel/SecurityVerdictPanel";
import BlockSenderButton from "~/components/BlockSenderButton";
import LoadError from "~/components/LoadError";
import NotPhishButton from "~/components/NotPhishButton";
import ReportPhishButton from "~/components/ReportPhishButton";
import { isFlaggedMail } from "~/components/phishsoc/verdict";
import { useHotkeys } from "~/hooks/useHotkeys";
import { useFeedback } from "~/lib/feedback";
import { readUnsent, unsentKey } from "~/lib/unsent";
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
import { canTrash, useMoveConversation } from "~/hooks/useMoveConversation";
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
	onDone,
}: {
	emailId: string;
	/** Overrides :mailboxId — set by /inbox, which has no route param. */
	mailboxId?: string;
	folder?: string;
	/** The message left this folder. Defaults to closing the pane. */
	onDone?: () => void;
}) {
	const params = useParams<{ mailboxId: string; folder: string }>();
	const mailboxId = mailboxIdProp ?? params.mailboxId;
	const folder = folderProp ?? params.folder;
	const {
		data: email,
		isError,
		refetch,
	} = useEmail(mailboxId, emailId) as { data?: Email; isError?: boolean; refetch: () => void };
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
	const done = onDone ?? closePanel;
	const feedback = useFeedback();
	const isSidecar = Boolean(currentMailbox?.sidecar || currentMailbox?.settings?.sidecar);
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

	const isFlagged = allMessages.some((m) => isFlaggedMail(m.security_verdict));
	const reply = (mode: "reply" | "reply-all" | "forward") =>
		startCompose({ mode, originalEmail: mode === "forward" ? email : lastReceivedMessage });
	const canReply = !!email && !isDraftFolder && !isComposing;
	useHotkeys(
		canReply
			? { r: () => reply("reply"), a: () => reply("reply-all"), f: () => reply("forward") }
			: {},
	);

	if (!email && isError) {
		return (
			<LoadError
				title="Couldn't open this message"
				onRetry={() => refetch()}
				secondary={{ label: "Close", onClick: closePanel }}
			/>
		);
	}
	if (!email) return <EmailPanelSkeleton />;

	const phishActions = (msg: Email) => (
		<>
			<ReportPhishButton labelled mailboxId={mailboxId} emailId={msg.id} />
			<BlockSenderButton
				labelled
				mailboxId={mailboxId}
				email={msg}
				isSidecar={isSidecar}
			/>
			<NotPhishButton labelled mailboxId={mailboxId} emailId={msg.id} />
		</>
	);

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
			done();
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
		done();
	};
	const handleDelete = () => {
		if (mailboxId && canTrash(email.folder_id || currentFolder)) {
			moveConversation({
				mailboxId,
				email,
				from: email.folder_id || currentFolder,
				to: Folders.TRASH,
				done: "Moved to Trash",
			});
			done();
		} else if (mailboxId) {
			if (!window.confirm("Delete this email for good? This can't be undone."))
				return;
			deleteEmailMut.mutate(
				{ mailboxId, id: email.id },
				{ onError: () => feedback.error("Couldn't delete email.") },
			);
			done();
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
		if (parseDraftOptions(target.draft_options)) {
			feedback.info("This draft holds more than one answer. Pick one in Today, or edit it here.");
			return;
		}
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
				isSidecar={isSidecar}
				isFlagged={isFlagged}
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
				{/* The warning comes before anything the sender wrote. */}
				{isFlagged && !hasThread && (
					<SecurityVerdictPanel email={email} banner actions={phishActions(email)} />
				)}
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
								verdictActions={isDraft ? undefined : phishActions(msg)}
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
						hideVerdict={isFlagged}
						email={email}
						mailboxId={mailboxId}
						onPreviewImage={(url, filename) =>
							setPreviewImage({ url, filename })
						}
					/>
				)}
			</div>

			{canReply && (
				<ReplyBar
					hasUnsentReply={
						!!lastReceivedMessage &&
						readUnsent(unsentKey({ mode: "reply", originalEmail: lastReceivedMessage })) !== null
					}
					onReply={() => reply("reply")}
					onReplyAll={() => reply("reply-all")}
					onForward={() => reply("forward")}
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
