// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

import type { VerdictTone } from "~/components/phishsoc/verdict";
import type { SendRequestStatus } from "~/types";

export const SEND_REQUEST_STATUS: Record<SendRequestStatus, { label: string; tone: VerdictTone }> = {
	pending: { label: "Waiting for you", tone: "suspect" },
	sending: { label: "Sending", tone: "info" },
	sent: { label: "Sent", tone: "safe" },
	denied: { label: "Denied", tone: "muted" },
	expired: { label: "Expired", tone: "muted" },
	edited: { label: "Moved to drafts", tone: "muted" },
	failed: { label: "Failed", tone: "danger" },
};

export function recipientList(field: string | string[] | null | undefined): string[] {
	if (!field) return [];
	return Array.isArray(field) ? field : [field];
}
