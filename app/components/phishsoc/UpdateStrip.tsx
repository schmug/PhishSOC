// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

import { ArrowsClockwiseIcon } from "@phosphor-icons/react";
import { useIsMutating } from "@tanstack/react-query";
import { useHasNewVersion } from "~/queries/version";

/** Offers a refresh after a deploy. It never reloads by itself. */
export default function UpdateStrip({ className = "" }: { className?: string }) {
	const hasNewVersion = useHasNewVersion();
	// A reload would cut off a send or a save that is still on its way.
	const isBusy = useIsMutating() > 0;
	return (
		<div role="status" className={`shrink-0 ${className}`}>
			{hasNewVersion && (
				<button
					type="button"
					disabled={isBusy}
					onClick={() => window.location.reload()}
					className="flex min-h-11 w-full items-center gap-3 border-t border-line bg-accent-tint px-4 py-2 text-left text-[14px] font-medium text-accent-ink hover:brightness-110 disabled:opacity-60 md:px-6 md:text-[13px]"
				>
					<ArrowsClockwiseIcon size={18} className="shrink-0" />
					<span className="min-w-0 flex-1">New version ready</span>
					<span className="shrink-0 underline underline-offset-2">Refresh</span>
				</button>
			)}
		</div>
	);
}
