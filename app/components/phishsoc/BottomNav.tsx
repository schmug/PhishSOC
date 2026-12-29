// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

import {
	EnvelopeSimpleIcon,
	ListChecksIcon,
	ListIcon,
	ShieldCheckIcon,
	SparkleIcon,
} from "@phosphor-icons/react";
import type { ReactNode } from "react";
import { Link, useLocation } from "react-router";

interface BottomNavProps {
	mailboxId: string | undefined;
	unread: number;
	isMenuOpen: boolean;
	onOpenMenu: () => void;
	isCopilotOpen: boolean;
	onOpenCopilot: () => void;
}

const ITEM =
	"relative flex min-w-0 flex-1 flex-col items-center justify-center gap-0.5 text-[11px] font-medium transition-colors";

function Item({
	active,
	icon,
	label,
	badge,
}: { active: boolean; icon: ReactNode; label: string; badge?: number }) {
	return (
		<>
			<span
				className={`relative flex h-8 w-14 items-center justify-center rounded-full transition-colors ${
					active ? "bg-accent-tint text-accent-ink" : ""
				}`}
			>
				{icon}
				{badge ? (
					<span
						aria-hidden
						className="absolute -top-0.5 left-[32px] min-w-[17px] rounded-full bg-accent-fill px-1 text-center text-[10px] font-semibold leading-[17px] text-white tabular-nums"
					>
						{badge > 99 ? "99+" : badge}
					</span>
				) : null}
			</span>
			<span className={active ? "text-ink" : ""}>{label}</span>
		</>
	);
}

/** Thumb-reach navigation on phones. */
export default function BottomNav({
	mailboxId,
	unread,
	isMenuOpen,
	onOpenMenu,
	isCopilotOpen,
	onOpenCopilot,
}: BottomNavProps) {
	const { pathname } = useLocation();
	const base = mailboxId ? `/mailbox/${encodeURIComponent(mailboxId)}` : "";
	const onToday = pathname === "/today";
	const onMail = pathname === "/inbox" || /\/(emails\/|search$)/.test(pathname);
	const onSecurity = pathname === "/" || /\/(dashboard|cases|hub)(\/|$)/.test(pathname);

	return (
		<nav
			aria-label="Quick navigation"
			className="md:hidden shrink-0 border-t border-line bg-frame pp-safe-b"
		>
			<div className="flex h-16 items-stretch px-1 text-ink-3">
				<Link to="/today" className={ITEM} aria-current={onToday ? "page" : undefined}>
					<Item
						active={onToday}
						icon={<ListChecksIcon size={22} weight={onToday ? "bold" : "regular"} />}
						label="Today"
					/>
				</Link>
				<Link
					to={mailboxId ? `${base}/emails/inbox` : "/inbox"}
					className={ITEM}
					aria-label={unread > 0 ? `Mail, ${unread} unread` : "Mail"}
					aria-current={onMail ? "page" : undefined}
				>
					<Item
						active={onMail}
						icon={<EnvelopeSimpleIcon size={22} weight={onMail ? "fill" : "regular"} />}
						label="Mail"
						badge={unread}
					/>
				</Link>
				<Link
					to={mailboxId ? `${base}/dashboard` : "/"}
					className={ITEM}
					aria-current={onSecurity ? "page" : undefined}
				>
					<Item
						active={onSecurity}
						icon={<ShieldCheckIcon size={22} weight={onSecurity ? "fill" : "regular"} />}
						label="Security"
					/>
				</Link>
				<button type="button" onClick={onOpenCopilot} aria-expanded={isCopilotOpen} className={ITEM}>
					<Item
						active={isCopilotOpen}
						icon={<SparkleIcon size={22} weight={isCopilotOpen ? "fill" : "regular"} />}
						label="Co-pilot"
					/>
				</button>
				<button
					type="button"
					onClick={onOpenMenu}
					aria-label="Open menu"
					aria-expanded={isMenuOpen}
					aria-controls={isMenuOpen ? "mobile-drawer" : undefined}
					className={ITEM}
				>
					<Item active={isMenuOpen} icon={<ListIcon size={22} />} label="Menu" />
				</button>
			</div>
		</nav>
	);
}
