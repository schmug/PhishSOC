// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

import { PencilSimpleIcon } from "@phosphor-icons/react";

/** Starts a new message: a floating button on phones, a header button above that. */
export default function ComposeButton({ onClick }: { onClick: () => void }) {
	return (
		<button
			type="button"
			onClick={onClick}
			className="pp-fab flex items-center justify-center gap-2 bg-accent-fill font-medium text-white transition-colors hover:bg-[var(--accent-fill-hover)] max-md:fixed max-md:right-4 max-md:bottom-[calc(5rem+env(safe-area-inset-bottom))] max-md:z-20 max-md:h-14 max-md:rounded-2xl max-md:px-5 max-md:text-[15px] max-md:shadow-[var(--shadow-pop)] md:h-9 md:rounded-md md:px-3 md:text-[13px]"
		>
			<PencilSimpleIcon size={16} weight="bold" className="max-md:h-5 max-md:w-5" />
			Compose
		</button>
	);
}
