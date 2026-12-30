#!/usr/bin/env node
// Decides whether the PR routine may merge a PR by itself.
//
//   node scripts/merge-gate.mjs <pr number>
//
// Prints JSON: { pass, sha, reasons, waiting }. Exit 0 = low risk and green,
// 1 = a person should merge it, 2 = checks are still running, 3 = the gate
// itself failed (treat as 1).
//
// Run it from a checkout of `main`, never from the PR's branch: a PR must not
// be able to change the rules it is judged by. It fails closed. A file that no
// LOW_RISK pattern names is risky, so a new folder starts out risky.
import { execFileSync } from "node:child_process";
import { pathToFileURL } from "node:url";

const REPO = "schmug/PhishSOC";
const OWNER_ID = 38227427; // schmug. Match the id, a login can be renamed.

export const LOW_RISK = [
	/^docs\/.+\.(md|png|jpg|svg)$/,
	/^(README|CHANGELOG)\.md$/,
	// Tests start out risky, because many hold a security rule in place. These
	// cover reports and display only, not the parsing of mail from outside.
	/^tests\/(dmarc|tlsrpt|bimi|dnssec|mta-sts)\/(?!.*(ingest|parser|ruf))[^/]+\.test\.ts$/,
	/^tests\/frontend\/(breadcrumb|cases-create-modal|dashboard|dmarc|domain-detail|domains-list|email-list-[a-z-]+|feedback|home|home-empty-state|shell-[a-z-]+|unified-inbox|verdict)\.test\.tsx?$/,
	/^app\/index\.css$/,
	/^app\/(components|routes)\/.+\.tsx$/,
];

/** Wins over LOW_RISK. */
export const RISKY = [
	// What the docs promise about security, and how operators handle secrets.
	/^docs\/security\//,
	/^docs\/(security-policies|step-up-auth|secrets|sidecar-credentials|claude-trigger)\.md$/,
	// What Claude follows when it works here.
	/(^|\/)CLAUDE\.md$/,
	/^docs\/routines\//,
	// Shows mail written by strangers.
	/^app\/components\/(EmailIframe|EmailPanel|EmailAttachmentList|RichTextEditor)\.tsx$/,
	/^app\/components\/email-panel\//,
	// The shield that marks flagged mail in the list and the reader.
	/^app\/components\/SenderAvatar\.tsx$/,
	// Sends mail, approves a send, or signs in.
	/^app\/components\/(Compose|Passkey|Push|SendRisk|Agent)/,
	/^app\/routes\/(send-requests?|today)\.tsx$/,
	// Changes who has access, what is blocked, or where data goes.
	/^app\/components\/(Acl|Block|Claude|Hub|MCP|Mcp|NewEmailWebhook|NotPhish|ReportPhish|Security|Sidecar)/,
	/^app\/components\/phishsoc\/(AgentPanelSlot|OrgAgentPanel|Shell)\.tsx$/,
	/^app\/routes\/(.*settings|org-acl-overview|hub)\.tsx$/,
];

/** Added app code that needs a person even in a low-risk file. */
export const RISKY_CODE =
	/dangerouslySetInnerHTML|innerHTML|outerHTML|srcDoc|<iframe|<script|\beval\(|new Function|\bimport\(|\bfetch\(|XMLHttpRequest|WebSocket|sendBeacon|postMessage|localStorage|sessionStorage|document\.cookie|navigator\.|window\.(open|location)|\bhref=|\bsrc=|https?:\/\/|useMutation|\bapi\./;

export const REQUIRED_CHECKS = [
	"Typecheck & Test",
	"Typecheck & Test (hub)",
	"Analyze (javascript-typescript)",
	"CodeQL",
];

const BLOCK_LABELS = ["needs-you", "needs-decision", "awaiting-human", "impl-blocked", "routine-pause", "hold", "security"];
const MAX_FILES = 12;
const MAX_LINES = 400;

/** `pr` and `files` are GitHub's own JSON; `checks` is its list of check runs. */
export function judge({ pr, files, checks }) {
	const reasons = [];
	const no = (r) => reasons.push(r);

	if (pr.state !== "open") no("the PR is not open");
	if (pr.draft) no("the PR is a draft");
	if (pr.user?.id !== OWNER_ID) no("the PR was not opened by schmug");
	if (!pr.head?.repo || pr.head.repo.id !== pr.base.repo.id) no("the branch is not in this repo");
	if (!pr.head?.ref?.startsWith("claude/")) no("the branch is not a claude/ branch");
	if (pr.base.ref !== "main") no(`it merges into ${pr.base.ref}, not main`);
	if (pr.mergeable === false) no("it conflicts with main");
	for (const l of pr.labels ?? []) if (BLOCK_LABELS.includes(l.name)) no(`it has the ${l.name} label`);

	if (files.length === 0) no("it changes no files");
	if (files.length !== pr.changed_files) no("the file list is incomplete");
	if (files.length > MAX_FILES) no(`it changes ${files.length} files (limit ${MAX_FILES})`);
	const lines = files.reduce((n, f) => n + f.changes, 0);
	if (lines > MAX_LINES) no(`it changes ${lines} lines (limit ${MAX_LINES})`);

	for (const f of files) {
		const paths = [f.filename, f.previous_filename].filter(Boolean);
		const bad = paths.find((p) => RISKY.some((r) => r.test(p)) || !LOW_RISK.some((r) => r.test(p)));
		if (bad) {
			no(`${bad} is not a low-risk file`);
			continue;
		}
		const isTest = f.filename.startsWith("tests/");
		const isApp = f.filename.startsWith("app/");
		if (f.status === "removed") no(`${f.filename} is deleted`);
		else if (isTest && f.deletions > f.additions) no(`${f.filename} loses more test lines than it gains`);
		else if (isApp && f.status !== "modified") no(`${f.filename} is a new or moved app file`);
		if (/\.(png|jpg)$/.test(f.filename)) continue;
		if (f.patch === undefined && f.changes > 0) no(`${f.filename} is too big for GitHub to show`);
		const added = (f.patch ?? "").split("\n").filter((l) => l.startsWith("+"));
		if (isTest && added.some((l) => /\.(skip|only|todo)\b|\bskipIf\b/.test(l))) no(`${f.filename} skips a test`);
		if (isApp && f.filename.endsWith(".tsx")) {
			const hit = added.map((l) => l.match(RISKY_CODE)?.[0]).find(Boolean);
			if (hit) no(`${f.filename} adds ${hit}`);
		}
		if (f.filename.endsWith(".css") && added.some((l) => /@import|url\(/.test(l))) no(`${f.filename} loads something`);
	}

	// A re-run adds a second entry with the same name. The newest one counts.
	const waiting = [];
	for (const name of REQUIRED_CHECKS) {
		const run = checks.filter((c) => c.name === name).sort((a, b) => b.id - a.id)[0];
		if (!run || run.status !== "completed") waiting.push(name);
		else if (run.conclusion !== "success") no(`${name}: ${run.conclusion}`);
	}
	return { pass: reasons.length === 0 && waiting.length === 0, sha: pr.head?.sha, reasons, waiting };
}

const gh = (path) => JSON.parse(execFileSync("gh", ["api", path], { encoding: "utf8", maxBuffer: 64 << 20 }));

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
	try {
		const n = Number(process.argv[2]);
		if (!Number.isInteger(n) || n <= 0) throw new Error("usage: node scripts/merge-gate.mjs <pr number>");
		const pr = gh(`repos/${REPO}/pulls/${n}`);
		const files = gh(`repos/${REPO}/pulls/${n}/files?per_page=100`);
		const checks = gh(`repos/${REPO}/commits/${pr.head.sha}/check-runs?per_page=100`).check_runs;
		// A push between the calls would pair one commit's checks with another's files.
		if (gh(`repos/${REPO}/pulls/${n}`).head.sha !== pr.head.sha) throw new Error("the branch moved while the gate ran");
		const out = judge({ pr, files, checks });
		console.log(JSON.stringify(out, null, 2));
		process.exitCode = out.pass ? 0 : out.reasons.length ? 1 : 2;
	} catch (e) {
		console.log(JSON.stringify({ pass: false, reasons: [`the gate failed: ${e.message}`], waiting: [] }, null, 2));
		process.exitCode = 3;
	}
}
