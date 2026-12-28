// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

import { Link, useParams } from "react-router";
import { PushCard } from "~/components/PushCard";
import VerdictPill from "~/components/phishsoc/VerdictPill";
import { SEND_REQUEST_STATUS, recipientList } from "~/lib/send-request-status";
import { useSendRequests } from "~/queries/send-requests";

/** Emails an MCP client asked to send from this mailbox (#790). */
export default function SendRequestsRoute() {
	const { mailboxId = "" } = useParams<{ mailboxId: string }>();
	const { data, isLoading, isError } = useSendRequests(mailboxId);
	const requests = data?.requests ?? [];

	return (
		<div className="px-4 md:px-10 py-8 max-w-[900px]">
			<h1 className="pp-serif text-[32px] leading-none text-ink mb-2">Send requests</h1>
			<p className="text-[13px] text-ink-3 max-w-xl mb-6">
				Emails an AI client wrote and asked to send from this mailbox. Nothing goes out until you
				approve it. A request expires after 72 hours.
			</p>
			<div className="mb-6">
				<PushCard mailboxId={mailboxId} />
			</div>
			{isLoading || isError || requests.length === 0 ? (
				<div className={`pp-card p-10 text-center text-[13px] ${isError ? "text-danger" : "text-ink-3"}`}>
					{isLoading ? "Loading…" : isError ? "Failed to load send requests" : "None"}
				</div>
			) : (
				<ul className="pp-card overflow-hidden">
					{requests.map((r) => (
						<li key={r.id} className="border-b border-line last:border-b-0">
							<Link
								to={`/mailbox/${encodeURIComponent(mailboxId)}/send-requests/${encodeURIComponent(r.id)}`}
								className="flex items-center gap-3 px-4 py-3 hover:bg-paper-2 transition-colors"
							>
								<div className="min-w-0 flex-1">
									<div className="text-[14px] text-ink truncate">{r.subject || "(no subject)"}</div>
									<div className="text-[12px] text-ink-3 truncate">
										To {recipientList(r.to).join(", ")} · {new Date(r.createdAt).toLocaleString()}
									</div>
								</div>
								<VerdictPill tone={SEND_REQUEST_STATUS[r.status].tone}>
									{SEND_REQUEST_STATUS[r.status].label}
								</VerdictPill>
							</Link>
						</li>
					))}
				</ul>
			)}
		</div>
	);
}
