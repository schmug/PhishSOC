// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

import {
	ArchiveIcon,
	FileTextIcon,
	FolderSimpleIcon,
	PaperPlaneTiltIcon,
	ShieldWarningIcon,
	TrashIcon,
	TrayIcon,
	WarningOctagonIcon,
	type Icon,
} from "@phosphor-icons/react";
import { Folders } from "shared/folders";

const ICONS: Record<string, Icon> = {
	[Folders.INBOX]: TrayIcon,
	[Folders.SENT]: PaperPlaneTiltIcon,
	[Folders.DRAFT]: FileTextIcon,
	[Folders.ARCHIVE]: ArchiveIcon,
	[Folders.SPAM]: WarningOctagonIcon,
	[Folders.QUARANTINE]: ShieldWarningIcon,
	[Folders.TRASH]: TrashIcon,
};

export function FolderIcon({ folderId, size = 16 }: { folderId: string; size?: number }) {
	const Icon = ICONS[folderId] ?? FolderSimpleIcon;
	return <Icon size={size} />;
}
