// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

import { CaretRightIcon, PaperPlaneTiltIcon } from "@phosphor-icons/react";
import { Link } from "react-router";
import { useDashboardSummary } from "~/queries/dashboard";

/** An agent's email is stuck until a person looks at it, so say so above the mail. */
export default function WaitingStrip({ mailboxId }: { mailboxId: string }) {
	const { data } = useDashboardSummary(mailboxId);
	const count = data?.pendingSendRequests ?? 0;
	if (count === 0) return null;
	return (
		<Link
			to={`/mailbox/${encodeURIComponent(mailboxId)}/send-requests`}
			className="flex min-h-11 shrink-0 items-center gap-3 border-b border-line bg-accent-tint px-4 py-2 text-[14px] font-medium text-accent-ink hover:brightness-110 md:px-5 md:text-[13px]"
		>
			<PaperPlaneTiltIcon size={18} weight="fill" className="shrink-0" />
			<span className="min-w-0 flex-1">
				{count === 1 ? "1 email needs" : `${count} emails need`} your approval to send
			</span>
			<CaretRightIcon size={14} className="shrink-0" />
		</Link>
	);
}
