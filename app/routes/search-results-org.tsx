// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

import { Button, Pagination, Tooltip } from "@cloudflare/kumo";
import { ArrowLeftIcon } from "@phosphor-icons/react";
import { useEffect, useMemo, useRef, useState } from "react";
import { useNavigate, useSearchParams } from "react-router";
import Shell from "~/components/phishsoc/Shell";
import { EmailListSkeleton } from "~/components/EmailListRow";
import { useFeedback } from "~/lib/feedback";
import type { Email } from "~/types";
import { useOrgSearchEmails, SEARCH_PAGE_SIZE, type OrgSearchResultRow } from "~/queries/search";
import { SearchEmptyState, SearchRow } from "./search-shared";

export default function SearchResultsOrgRoute() {
	const [searchParams] = useSearchParams();
	const navigate = useNavigate();
	const urlQuery = searchParams.get("q") || "";
	const [page, setPage] = useState(1);
	const searchKey = useMemo(() => `_org::${urlQuery}`, [urlQuery]);
	const prevSearchKeyRef = useRef(searchKey);
	const searchChanged = prevSearchKeyRef.current !== searchKey;
	const currentPage = searchChanged ? 1 : page;

	useEffect(() => {
		if (!searchChanged) return;
		prevSearchKeyRef.current = searchKey;
		setPage(1);
	}, [searchChanged, searchKey]);

	const { data: searchData, isLoading, isError } = useOrgSearchEmails(urlQuery, currentPage);
	const results = searchData?.results ?? [];
	const totalCount = searchData?.totalCount ?? 0;

	const feedback = useFeedback();
	useEffect(() => {
		if (isError) feedback.error("Search failed. Try again.");
	}, [isError, feedback]);

	// Org-scope rows can't open an in-page panel — selection state lives in
	// per-mailbox UI stores. Drop the user into the originating mailbox's
	// search page (same query) so they can interact with the email there.
	const handleRowClick = (email: OrgSearchResultRow) => {
		navigate(
			`/mailbox/${encodeURIComponent(email.mailbox_id)}/search?q=${encodeURIComponent(urlQuery)}`,
		);
	};


	return (
		<Shell>
			<div className="flex flex-col h-full">
				<div className="flex items-center gap-2 px-4 py-3.5 border-b border-line shrink-0 md:px-5">
					<Tooltip content="Back" side="bottom" asChild><Button variant="ghost" shape="square" size="sm" icon={<ArrowLeftIcon size={18} />} onClick={() => navigate("/")} aria-label="Back" /></Tooltip>
					<div className="min-w-0 flex-1">
						<h1 className="pp-serif truncate text-[26px] leading-none text-ink">Search Results</h1>
						{!isLoading && (
							<span className="text-sm text-ink-3">
								{totalCount} result{totalCount !== 1 ? "s" : ""} across all mailboxes{urlQuery ? ` for "${urlQuery}"` : ""}
							</span>
						)}
					</div>
				</div>
				<div className="flex-1 overflow-y-auto">
					{isLoading ? (
						<EmailListSkeleton />
					) : results.length === 0 ? (
						<SearchEmptyState query={urlQuery} />
					) : (
						results.map((email) => (
							<SearchRow
								key={`${email.mailbox_id}:${email.id}`}
								email={email}
								query={urlQuery}
								folderName={(email as Email & { folder_name?: string }).folder_name}
								mailboxLabel={email.mailbox_email}
								onOpen={() => handleRowClick(email)}
							/>
						))
					)}
				</div>
				{totalCount > SEARCH_PAGE_SIZE && <div className="flex justify-center py-3 border-t border-line shrink-0"><Pagination page={currentPage} setPage={setPage} perPage={SEARCH_PAGE_SIZE} totalCount={totalCount} /></div>}
			</div>
		</Shell>
	);
}
