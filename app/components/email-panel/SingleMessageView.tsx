// Copyright (c) 2026 Cloudflare, Inc.
// Licensed under the Apache 2.0 license found in the LICENSE file or at:
//     https://opensource.org/licenses/Apache-2.0

import { useState } from "react";
import { draftedByText } from "shared/draft";
import EmailAttachmentList from "~/components/EmailAttachmentList";
import EmailIframe from "~/components/EmailIframe";
import SenderAvatar from "~/components/SenderAvatar";
import SenderAddress from "~/components/email-panel/SenderAddress";
import SafeLinkInspector from "~/components/email-panel/SafeLinkInspector";
import SecurityVerdictPanel from "~/components/email-panel/SecurityVerdictPanel";
import { isFlaggedMail, verdictActionToPill } from "~/components/phishsoc/verdict";
import { formatDetailDate, rewriteInlineImages } from "~/lib/utils";
import { type Email, parseVerdict } from "~/types";

interface SingleMessageViewProps {
	email: Email;
	mailboxId?: string;
	onPreviewImage: (url: string, filename: string) => void;
	/** The pane already shows the verdict above the subject. */
	hideVerdict?: boolean;
}

export default function SingleMessageView({
	email,
	mailboxId,
	onPreviewImage,
	hideVerdict,
}: SingleMessageViewProps) {
	const [inspectedUrl, setInspectedUrl] = useState<string | null>(null);
	const draftedBy = draftedByText(email);
	const isFlagged = isFlaggedMail(email.security_verdict);

	return (
		<div className="flex flex-col pb-6">
			<div className="flex items-start gap-3 px-4 py-2 md:px-6">
				<SenderAvatar sender={email.sender} flagged={verdictActionToPill(parseVerdict(email.security_verdict)?.action)?.tone} />
				<div className="min-w-0 flex-1 pt-px">
					<div className="text-[14px] leading-snug">
						<SenderAddress address={email.sender} />
					</div>
					<div className="mt-0.5 flex flex-wrap gap-x-2 text-[13px] text-ink-3">
						<span className="break-all">To: {email.recipient}</span>
						<span aria-hidden>·</span>
						<span>{formatDetailDate(email.date)}</span>
					</div>
					{draftedBy && <div className="mt-0.5 break-words text-[13px] text-ink-2">{draftedBy}</div>}
				</div>
			</div>

			{!hideVerdict && <SecurityVerdictPanel email={email} />}

			{inspectedUrl && mailboxId && (
				<SafeLinkInspector
					href={inspectedUrl}
					emailId={email.id}
					mailboxId={mailboxId}
					isFlagged={isFlagged}
					onClose={() => setInspectedUrl(null)}
				/>
			)}

			<div className="max-w-[calc(760px+3rem)] px-4 pt-4 md:px-6">
				<EmailIframe
					autoSize
					defuseLinks={isFlagged}
					body={rewriteInlineImages(
						email.body || "",
						mailboxId || "",
						email.id,
						email.attachments,
					)}
					onLinkClick={setInspectedUrl}
				/>
			</div>

			<EmailAttachmentList
				mailboxId={mailboxId}
				emailId={email.id}
				attachments={email.attachments}
				onPreviewImage={onPreviewImage}
				className="px-4 pt-5 shrink-0 md:px-6"
				showHeading
			/>
		</div>
	);
}
