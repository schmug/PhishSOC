// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

import { Banner, Button, Input } from "@cloudflare/kumo";
import { useEffect, useState } from "react";
import { Link, useNavigate, useParams } from "react-router";
import { aiAuthor } from "shared/draft";
import EmailIframe from "~/components/EmailIframe";
import VerdictPill from "~/components/phishsoc/VerdictPill";
import SendRiskReasons from "~/components/SendRiskReasons";
import { useFeedback } from "~/lib/feedback";
import { requiredRiskMessage, serverRequiredRisk, type SendRiskPreview } from "~/lib/send-risk-preview";
import { SEND_REQUEST_STATUS, recipientList } from "~/lib/send-request-status";
import { StepUpNoPasskeyError, requestStepUpConfirmation } from "~/lib/step-up-confirm";
import { formatBytes } from "~/lib/utils";
import { useRefreshSendRequests, useSendRequest } from "~/queries/send-requests";
import api from "~/services/api";
import type { SendRequest } from "~/types";

type Action = "approve" | "deny" | "edit";

/** One email an MCP client asked to send. A person reads it here and decides (#790). */
export default function SendRequestRoute() {
	const { mailboxId = "", requestId = "" } = useParams<{ mailboxId: string; requestId: string }>();
	const { data, isLoading } = useSendRequest(mailboxId, requestId);
	const listUrl = `/mailbox/${encodeURIComponent(mailboxId)}/send-requests`;

	return (
		<div className="pp-page !max-w-[900px]">
			<Link to={listUrl} className="text-[13px] text-ink-3 hover:text-ink">
				All send requests
			</Link>
			{data ? (
				<RequestView key={data.request.id} mailboxId={mailboxId} request={data.request} />
			) : (
				<div className="pp-card p-10 mt-4 text-center text-ink-3 text-[13px]">
					{isLoading ? "Loading…" : "This send request was not found."}
				</div>
			)}
		</div>
	);
}

function RequestView({ mailboxId, request }: { mailboxId: string; request: SendRequest }) {
	const feedback = useFeedback();
	const navigate = useNavigate();
	const refresh = useRefreshSendRequests(mailboxId);
	const [busy, setBusy] = useState<Action | null>(null);
	const [error, setError] = useState<string | null>(null);
	const [reason, setReason] = useState("");
	const [phrase, setPhrase] = useState("");
	const [clicked, setClicked] = useState<string | null>(null);
	const [risk, setRisk] = useState<SendRiskPreview>(request.risk ?? { tier: 1, reasons: [] });
	useEffect(() => {
		if (request.risk) setRisk(request.risk);
	}, [request.risk]);

	const pending = request.status === "pending";
	const status = SEND_REQUEST_STATUS[request.status];
	const firstRecipient = recipientList(request.to)[0] ?? "";
	const needsPhrase = risk.tier >= 2;

	const run = async (action: Action, work: () => Promise<void>) => {
		setBusy(action);
		setError(null);
		try {
			await work();
		} catch (err) {
			// Send risk is checked again at approval. If it went up, show why and ask again.
			const required = serverRequiredRisk(err);
			if (required) setRisk(required);
			setError(
				required
					? requiredRiskMessage(required)
					: err instanceof StepUpNoPasskeyError
						? "No passkey enrolled. Add one in Settings → Passkeys, then approve again."
						: err instanceof Error
							? err.message
							: "Something went wrong.",
			);
		} finally {
			await refresh();
			setBusy(null);
		}
	};

	const approve = () =>
		run("approve", async () => {
			if (needsPhrase && phrase.trim().toLowerCase() !== firstRecipient.trim().toLowerCase()) {
				throw new Error(`Type "${firstRecipient}" to confirm before sending.`);
			}
			// These must be the stored values: the server binds the token to their hash.
			const token = await requestStepUpConfirmation({
				tier: needsPhrase ? 2 : 1,
				mailboxId,
				to: request.to,
				cc: request.cc ?? undefined,
				bcc: request.bcc ?? undefined,
				subject: request.subject,
				body: request.body ?? "",
				attachmentIds: request.attachments.map((a) => a.filename),
			});
			await api.approveSendRequest(mailboxId, request.id, token);
			feedback.success("Email sent!");
		});

	const deny = () =>
		run("deny", async () => {
			await api.denySendRequest(mailboxId, request.id, reason.trim() || undefined);
			feedback.success("Request denied. Nothing was sent.");
		});

	const edit = () =>
		run("edit", async () => {
			const { draftId } = await api.editSendRequest(mailboxId, request.id);
			navigate(`/mailbox/${encodeURIComponent(mailboxId)}/emails/draft?email=${encodeURIComponent(draftId)}`);
		});

	return (
		<div className="mt-4 space-y-4">
			<div className="flex items-start gap-3">
				<h1 className="flex-1 min-w-0 break-words text-[20px] font-medium text-ink">
					{request.subject || "(no subject)"}
				</h1>
				<VerdictPill tone={status.tone}>{status.label}</VerdictPill>
			</div>

			<dl className="pp-card p-4 grid grid-cols-[auto_1fr] gap-x-4 gap-y-1.5 text-[13px]">
				<Field label="From" value={mailboxId} />
				<Field label="To" value={recipientList(request.to).join(", ")} />
				<Field label="Cc" value={recipientList(request.cc).join(", ")} />
				<Field label="Bcc" value={recipientList(request.bcc).join(", ")} />
				<Field label="Asked by" value={`${aiAuthor({ drafted_by: request.draftedBy ?? request.agent }) ?? "An AI client"}${request.requestedBy ? ` signed in as ${request.requestedBy}` : ""}`} />
				<Field label="Asked" value={new Date(request.createdAt).toLocaleString()} />
				{pending ? (
					<Field label="Expires" value={new Date(request.expiresAt).toLocaleString()} />
				) : (
					<Field
						label="Decided"
						value={
							request.decidedAt
								? `${new Date(request.decidedAt).toLocaleString()} by ${request.decidedBy}`
								: ""
						}
					/>
				)}
				<Field label="Reason" value={request.denyReason ?? ""} />
				<Field label="Problem" value={request.error ?? ""} />
			</dl>

			{request.attachments.length > 0 && (
				<ul className="flex flex-wrap gap-2" aria-label="Attachments">
					{request.attachments.map((a) => (
						<li key={a.id} className="rounded-md border border-line px-3 py-2 text-[13px] text-ink-3">
							{pending ? (
								<a
									className="text-ink underline"
									href={`/api/v1/mailboxes/${encodeURIComponent(mailboxId)}/send-requests/${encodeURIComponent(request.id)}/attachments/${encodeURIComponent(a.id)}`}
								>
									{a.filename}
								</a>
							) : (
								<span className="text-ink">{a.filename}</span>
							)}{" "}
							{formatBytes(a.size)}
						</li>
					))}
				</ul>
			)}

			{!pending && (
				<p className="text-[13px] text-ink-3">
					{request.status === "sent" && !request.error
						? "The email is in the Sent folder."
						: "The text of the email is no longer kept here."}
				</p>
			)}

			{pending && (
				<>
					<div className="pp-card p-4">
						<EmailIframe body={request.body ?? ""} autoSize onLinkClick={setClicked} />
					</div>
					{clicked && (
						<p className="text-[13px] text-ink-2 break-all" role="status">
							That link opens {clicked}
						</p>
					)}
					<details className="text-[13px] text-ink-2" open={(request.links ?? []).length > 0}>
						<summary className="cursor-pointer">Plain text and links</summary>
						<pre className="mt-2 whitespace-pre-wrap break-words font-sans">{request.text}</pre>
						{(request.links ?? []).length > 0 && (
							<ul className="mt-2 list-disc ml-4 break-all" aria-label="Links">
								{request.links!.map((l) => (
									<li key={l}>{l}</li>
								))}
							</ul>
						)}
					</details>

					<SendRiskReasons reasons={risk.reasons} />
					{needsPhrase && (
						<Input
							label={`Type "${firstRecipient}" to confirm`}
							type="text"
							size="sm"
							value={phrase}
							onChange={(e) => setPhrase(e.target.value)}
						/>
					)}
					{error && <Banner variant="error">{error}</Banner>}
					<div className="flex flex-wrap items-center gap-2">
						<Button variant="primary" loading={busy === "approve"} disabled={busy !== null} onClick={approve}>
							Approve and send
						</Button>
						{request.attachments.length === 0 && (
							<Button variant="secondary" loading={busy === "edit"} disabled={busy !== null} onClick={edit}>
								Edit as a draft
							</Button>
						)}
					</div>
					<div className="flex flex-wrap items-end gap-2">
						<div className="flex-1 min-w-[200px]">
							<Input
								label="Reason for denying (optional, the AI client can read it)"
								type="text"
								size="sm"
								maxLength={500}
								value={reason}
								onChange={(e) => setReason(e.target.value)}
							/>
						</div>
						<Button variant="secondary" loading={busy === "deny"} disabled={busy !== null} onClick={deny}>
							Deny
						</Button>
					</div>
				</>
			)}
		</div>
	);
}

function Field({ label, value }: { label: string; value: string }) {
	if (!value) return null;
	return (
		<>
			<dt className="text-ink-3">{label}</dt>
			<dd className="text-ink break-words min-w-0">{value}</dd>
		</>
	);
}
