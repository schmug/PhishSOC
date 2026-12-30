// Copyright (c) 2026 Cloudflare, Inc.
// Licensed under the Apache 2.0 license found in the LICENSE file or at:
//     https://opensource.org/licenses/Apache-2.0

import type { ReactNode } from "react";
import ComposePanel from "~/components/ComposePanel";
import type { ComposeFromPicker } from "~/components/ComposePanel";
import EmailPanel from "~/components/EmailPanel";
import { useBackLayer } from "~/hooks/useBackLayer";
import { useUIStore } from "~/hooks/useUIStore";

interface MailboxSplitViewProps {
	selectedEmailId: string | null;
	isComposing: boolean;
	children: ReactNode;
	/** /inbox only: mailbox owning the selected row. Per-mailbox pages omit it and the panels read :mailboxId. */
	mailboxId?: string;
	folder?: string;
	/** /inbox only: From picker for a new message. */
	fromPicker?: ComposeFromPicker;
	/** The open message left this folder. Defaults to closing it. */
	onDone?: () => void;
	/** Shown for the selected row instead of the message. */
	panel?: ReactNode;
}

export default function MailboxSplitView({
	selectedEmailId,
	isComposing,
	children,
	mailboxId,
	folder,
	fromPicker,
	onDone,
	panel,
}: MailboxSplitViewProps) {
	const isPanelOpen = selectedEmailId !== null || isComposing;
	const { closePanel, closeCompose, isAgentPanelOpen } = useUIStore();
	useBackLayer(selectedEmailId !== null, closePanel);
	useBackLayer(isComposing, closeCompose);

	return (
		<div className="flex h-full">
			<div
				className={`flex flex-col min-w-0 shrink-0 ${
					isPanelOpen
						? // The co-pilot takes 380px beside the page from xl up. Until there is
							// room for three columns, the message matters more than the list.
							`hidden md:flex md:w-[340px] xl:w-[400px] md:border-r md:border-line ${isAgentPanelOpen ? "xl:max-2xl:hidden" : ""}`
						: "w-full"
				}`}
			>
				{children}
			</div>
			{isPanelOpen && (
				<div className="flex-1 flex flex-col min-w-0 overflow-hidden w-full md:w-auto">
					{isComposing && !selectedEmailId ? (
						<ComposePanel mailboxId={mailboxId} folder={folder} fromPicker={fromPicker} />
					) : isComposing && selectedEmailId ? (
						// The reply docks under the message it answers. A phone has no room
						// for both, so the composer takes the screen.
						<div className="flex flex-col h-full">
							<div className="hidden md:block flex-1 min-h-0">
								{panel ?? <EmailPanel emailId={selectedEmailId} mailboxId={mailboxId} folder={folder} onDone={onDone} />}
							</div>
							<div className="h-full md:h-[56%] md:border-t md:border-line-strong">
								<ComposePanel mailboxId={mailboxId} folder={folder} fromPicker={fromPicker} />
							</div>
						</div>
					) : selectedEmailId ? (
						(panel ?? <EmailPanel emailId={selectedEmailId} mailboxId={mailboxId} folder={folder} onDone={onDone} />)
					) : null}
				</div>
			)}
		</div>
	);
}
