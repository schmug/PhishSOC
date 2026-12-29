// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

/**
 * Shared search-results helpers used by both the per-mailbox and org-scope
 * search pages so the empty/no-results affordance + query highlighting stay
 * identical across the two surfaces (#197).
 */

import { MagnifyingGlassIcon } from "@phosphor-icons/react";
import { formatListDate } from "shared/dates";
import { getFolderDisplayName } from "shared/folders";
import SenderAvatar from "~/components/SenderAvatar";
import VerdictPill from "~/components/phishsoc/VerdictPill";
import { verdictActionToPill } from "~/components/phishsoc/verdict";
import { getSnippetText } from "~/lib/utils";
import { type Email, parseVerdict } from "~/types";

// ⚡ Bolt: Cache regex parsing for highlightTerms to prevent expensive recompilation
// inside the map() rendering loops for search results.
const queryCache = new Map<
	string,
	{ regex: RegExp; lowerEscaped: string } | null
>();

export function highlightTerms(text: string, query: string): React.ReactNode {
	if (!query || !text) return text;

	let parsed = queryCache.get(query);
	if (parsed === undefined) {
		const freeText = query
			.replace(/\b(?:from|to|subject|in|is|has|before|after):"[^"]*"/gi, "")
			.replace(/\b(?:from|to|subject|in|is|has|before|after):\S+/gi, "")
			.trim();
		if (!freeText) {
			parsed = null;
		} else {
			try {
				const escaped = freeText.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
				const regex = new RegExp(`(${escaped})`, "gi");
				const lowerEscaped = escaped.toLowerCase();
				parsed = { regex, lowerEscaped };
			} catch {
				parsed = null;
			}
		}

		// ⚡ Bolt: Prevent memory leaks by maintaining a bounded size (evicts oldest entry)
		if (queryCache.size >= 100) {
			const firstKey = queryCache.keys().next().value;
			if (firstKey !== undefined) {
				queryCache.delete(firstKey);
			}
		}
		queryCache.set(query, parsed);
	}

	if (!parsed) return text;

	try {
		const parts = text.split(parsed.regex);
		if (parts.length === 1) return text;
		// Avoid `regex.test()` with the `g` flag — its stateful `lastIndex`
		// produces alternating true/false results across iterations.
		return parts.map((part, i) =>
			part.toLowerCase() === parsed.lowerEscaped ? (
				<mark
					// biome-ignore lint/suspicious/noArrayIndexKey: Safe to use index as key here since array represents fixed string splits that aren't reordered.
					key={i}
					className="bg-accent-tint text-accent-ink rounded-sm px-0.5"
				>
					{part}
				</mark>
			) : (
				part
			),
		);
	} catch {
		return text;
	}
}

export function SearchEmptyState({ query }: { query: string }) {
	return (
		<div className="flex flex-col items-center justify-center py-24 px-6 text-center">
			<div className="mb-4">
				<MagnifyingGlassIcon size={48} weight="thin" className="text-ink-3" />
			</div>
			<h3 className="text-base font-semibold text-ink mb-1.5">
				No results found
			</h3>
			<p className="text-sm text-ink-3 max-w-xs">
				{query
					? `Nothing matched "${query}". Try different keywords or check your spelling.`
					: "Enter a search term to find emails by subject, sender, or content."}
			</p>
			{query && (
				<p className="text-xs text-ink-3 mt-3 max-w-sm">
					Tip: Use operators like{" "}
					<code className="bg-paper-3 px-1 rounded pp-mono">from:name</code>,{" "}
					<code className="bg-paper-3 px-1 rounded pp-mono">is:unread</code>,{" "}
					<code className="bg-paper-3 px-1 rounded pp-mono">
						has:attachment
					</code>
					,{" "}
					<code className="bg-paper-3 px-1 rounded pp-mono">
						before:2025-01-01
					</code>
				</p>
			)}
		</div>
	);
}

/** One search hit. Same shape as a mail-list row, with the matches marked. */
export function SearchRow({
	email,
	query,
	folderName,
	mailboxLabel,
	isSelected = false,
	onOpen,
}: {
	email: Email;
	query: string;
	folderName?: string | null;
	mailboxLabel?: string;
	isSelected?: boolean;
	onOpen: () => void;
}) {
	const snippet = getSnippetText(email.snippet, 120);
	const verdict = parseVerdict(email.security_verdict);
	const flagged = verdictActionToPill(verdict?.action, verdict?.scan_failed);
	const [name, domain] = email.sender.split("@");
	return (
		<div
			role="button"
			tabIndex={0}
			onClick={onOpen}
			onKeyDown={(e) => {
				if (e.key === "Enter" || e.key === " ") {
					e.preventDefault();
					onOpen();
				}
			}}
			className={`relative flex w-full cursor-pointer items-start gap-3 border-b border-line px-4 py-3 text-left transition-colors focus-visible:-outline-offset-2 md:px-5 ${
				isSelected ? "bg-paper-3" : email.read ? "hover:bg-paper-2" : "bg-raised hover:bg-paper-2"
			}`}
		>
			{!email.read && <span aria-hidden className="absolute inset-y-0 left-0 w-[3px] bg-accent" />}
			<SenderAvatar sender={email.sender} flagged={flagged?.tone} />
			<div className="min-w-0 flex-1 text-[14px] leading-[1.4]">
				<div className="flex items-baseline gap-1.5">
					<span
						className={`max-w-[70%] shrink-0 truncate text-[15px] text-ink ${email.read ? "" : "font-semibold"}`}
					>
						{highlightTerms(name, query)}
					</span>
					{domain && <span className="min-w-0 truncate text-[13px] text-ink-3">@{domain}</span>}
					<span className="ml-auto shrink-0 pl-2 text-[12px] text-ink-3 tabular-nums">
						{formatListDate(email.date)}
					</span>
				</div>
				<div className={`truncate ${email.read ? "text-ink-2" : "font-medium text-ink"}`}>
					{highlightTerms(email.subject, query)}
				</div>
				{snippet && <div className="truncate text-ink-3">{highlightTerms(snippet, query)}</div>}
				{(flagged || folderName || mailboxLabel) && (
					<div className="mt-1.5 flex min-w-0 items-center gap-2 text-[12px] text-ink-3">
						{flagged && <VerdictPill tone={flagged.tone}>{flagged.label}</VerdictPill>}
						{folderName && (
							<span className="shrink-0 rounded-full border border-line px-2 py-px">
								{getFolderDisplayName(folderName.toLowerCase())}
							</span>
						)}
						{mailboxLabel && <span className="truncate">{mailboxLabel}</span>}
					</div>
				)}
			</div>
		</div>
	);
}
