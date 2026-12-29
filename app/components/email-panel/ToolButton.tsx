// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

import { Loader, Tooltip } from "@cloudflare/kumo";
import type { ReactNode } from "react";

interface ToolButtonProps {
	label: string;
	icon: ReactNode;
	onClick: () => void;
	disabled?: boolean;
	loading?: boolean;
	/** Sits in the "More actions" sheet on phones, where it shows its label. */
	inSheet?: boolean;
	/** Shows its label at every size: used on a warning, where a bare icon is too coy. */
	labelled?: boolean;
	className?: string;
	"aria-expanded"?: boolean;
	"aria-controls"?: string;
}

/** Reading-pane action: a tooltipped icon on desktop, touch-sized on phones. */
export default function ToolButton({
	label,
	icon,
	onClick,
	disabled,
	loading,
	inSheet,
	labelled,
	className = "",
	...aria
}: ToolButtonProps) {
	if (labelled) {
		return (
			<button
				type="button"
				onClick={onClick}
				disabled={disabled || loading}
				className={`flex h-11 shrink-0 items-center gap-2 whitespace-nowrap rounded-md border border-line-strong bg-raised px-3 max-md:[&>svg]:hidden text-[13px] font-medium text-ink transition-colors hover:bg-paper-2 disabled:opacity-40 md:h-9 ${className}`}
				{...aria}
			>
				{loading ? <Loader size="sm" /> : icon}
				{label}
			</button>
		);
	}
	return (
		<Tooltip content={label} side="bottom" asChild>
			<button
				type="button"
				onClick={onClick}
				disabled={disabled || loading}
				aria-label={label}
				className={`flex h-11 shrink-0 items-center rounded-md text-ink-2 transition-colors hover:bg-paper-3 hover:text-ink disabled:opacity-40 md:h-8 md:w-8 md:justify-center ${
					inSheet ? "w-full gap-3.5 text-[15px] max-md:h-[52px] max-md:px-5" : "w-11 justify-center"
				} ${className}`}
				{...aria}
			>
				{loading ? <Loader size="sm" /> : icon}
				{inSheet && <span className="md:hidden">{label}</span>}
			</button>
		</Tooltip>
	);
}
