// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

import { Button } from "@cloudflare/kumo";
import { CloudSlashIcon } from "@phosphor-icons/react";

interface LoadErrorProps {
	title: string;
	onRetry: () => void;
	secondary?: { label: string; onClick: () => void };
}

/** A failed load must never look like an empty folder. */
export default function LoadError({ title, onRetry, secondary }: LoadErrorProps) {
	return (
		<div role="alert" className="flex h-full flex-col items-center justify-center px-6 py-20 text-center">
			<CloudSlashIcon size={44} weight="thin" className="mb-4 text-ink-3" />
			<h3 className="mb-1.5 text-[16px] font-semibold text-ink">{title}</h3>
			<p className="mb-5 max-w-xs text-[14px] text-ink-3">
				Your mail is safe. The server didn't answer. Check the connection and try again.
			</p>
			<div className="flex gap-2">
				{secondary && (
					<Button variant="ghost" className="max-md:h-11" onClick={secondary.onClick}>
						{secondary.label}
					</Button>
				)}
				<Button variant="primary" className="max-md:h-11" onClick={onRetry}>
					Try again
				</Button>
			</div>
		</div>
	);
}
