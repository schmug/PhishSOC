// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

/**
 * What happens to a message whose synchronous scan threw. It stays where it
 * was delivered, marked "not scanned", and the deep scan still runs: a fault
 * on our side must neither hide real mail nor pass mail off as checked.
 */

import type { MailboxDO } from "../durableObject";
import { emptyVerdict } from "./auth";
import { extractUrls } from "./urls";
import { DEFAULT_THRESHOLDS, type FinalVerdict } from "./verdict";

const EXPLANATION = "The security scan failed, so this message was not checked";

/**
 * `tag`, so auto-draft stays off. The score sits at the tag threshold, which
 * gives the deep scan a base it can raise to quarantine.
 */
export function scanFailedVerdict(tagThreshold: number = DEFAULT_THRESHOLDS.tag): FinalVerdict {
	return {
		action: "tag",
		score: tagThreshold,
		confidence: 0,
		explanation: EXPLANATION,
		auth: emptyVerdict(),
		classification: { label: "unavailable", confidence: 0, reasoning: "" },
		signals: [EXPLANATION],
		scan_failed: true,
	};
}

/**
 * Store the "not scanned" verdict, and the message's links, which the deep
 * scan reads from storage. Never throws.
 */
export async function recordScanFailure(
	stub: Pick<DurableObjectStub<MailboxDO>, "persistSecurityVerdict" | "insertUrls">,
	messageId: string,
	body: string,
	tagThreshold?: number,
): Promise<FinalVerdict> {
	const verdict = scanFailedVerdict(tagThreshold);
	try {
		await stub.persistSecurityVerdict(messageId, {
			verdict_json: JSON.stringify(verdict),
			score: verdict.score,
			explanation: verdict.explanation,
		});
	} catch (e) {
		console.error("recordScanFailure: verdict not stored:", (e as Error).message);
	}
	try {
		const urls = extractUrls(body);
		if (urls.length > 0) {
			await stub.insertUrls(
				messageId,
				urls.map((u) => ({
					url: u.url,
					display_text: u.display_text ?? null,
					is_homograph: u.is_homograph ? 1 : 0,
					is_shortener: u.is_shortener ? 1 : 0,
				})),
			);
		}
	} catch (e) {
		console.error("recordScanFailure: links not stored:", (e as Error).message);
	}
	return verdict;
}
