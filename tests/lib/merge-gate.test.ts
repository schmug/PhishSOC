import { describe, expect, it } from "vitest";
// @ts-expect-error a plain .mjs script with no types
import { REQUIRED_CHECKS, judge } from "../../scripts/merge-gate.mjs";

const repo = { id: 1 };
const green = REQUIRED_CHECKS.map((name: string, id: number) => ({ id, name, status: "completed", conclusion: "success" }));
const file = (filename: string, patch = "+hello", more = {}) => ({
	filename,
	status: "modified",
	additions: 1,
	deletions: 0,
	changes: 1,
	patch,
	...more,
});
const run = (files: unknown[], pr = {}, checks: unknown[] = green) =>
	judge({
		pr: {
			state: "open",
			draft: false,
			mergeable: true,
			user: { id: 38227427 },
			head: { repo, ref: "claude/x", sha: "abc" },
			base: { repo, ref: "main" },
			labels: [],
			changed_files: files.length,
			...pr,
		},
		files,
		checks,
	});

describe("the PR routine's merge gate", () => {
	it.each(["docs/testing.md", "README.md", "app/routes/home.tsx", "app/components/phishsoc/Sparkline.tsx", "tests/dmarc/geo.test.ts"])(
		"passes a small change to %s",
		(f) => expect(run([file(f)])).toEqual({ pass: true, sha: "abc", reasons: [], waiting: [] }),
	);

	it.each([
		"workers/index.ts",
		"wrangler.jsonc",
		"package-lock.json",
		".github/workflows/ci.yml",
		"scripts/merge-gate.mjs",
		"tests/lib/../../workers/index.ts",
		"CLAUDE.md",
		"app/CLAUDE.md",
		"docs/routines/pr-merge.md",
		"docs/security/THREAT_MODEL.md",
		"tests/security/auth.test.ts",
		"tests/dmarc/ingest.test.ts",
		"tests/lib/send-risk-gate.test.ts",
		"tests/lib/merge-gate.test.ts",
		"tests/routes/acl-members.test.ts",
		"tests/frontend/email-iframe.test.tsx",
		"tests/frontend/step-up-confirm.test.ts",
		"test/durableObject/any.test.ts",
		"hub/tests/any.test.ts",
		"tests/frontend/setup.ts",
		"app/components/EmailIframe.tsx",
		"app/components/email-panel/SafeLinkInspector.tsx",
		"app/components/ComposeEmail.tsx",
		"app/routes/settings.tsx",
		"app/routes/send-request.tsx",
		"app/lib/utils.ts",
		"public/sw.js",
		"some-new-folder/file.ts",
	])("leaves %s to a person, even beside a safe file", (f) => {
		expect(run([file("README.md"), file(f)]).pass).toBe(false);
	});

	it("looks at the old name of a moved file", () => {
		expect(run([file("docs/a.md", "+x", { status: "renamed", previous_filename: "SECURITY_SPEC.md" })]).pass).toBe(false);
	});

	it.each(['+<div dangerouslySetInnerHTML={{ __html: x }} />', '+<a href={url}>x</a>', '+fetch("/api/x")', "+localStorage.clear()"])(
		"stops risky app code: %s",
		(p) => expect(run([file("app/routes/home.tsx", p)]).pass).toBe(false),
	);

	it("stops new app files, deleted files, weaker tests and hidden diffs", () => {
		const t = "tests/dmarc/geo.test.ts";
		expect(run([file("app/routes/new.tsx", "+x", { status: "added" })]).pass).toBe(false);
		expect(run([file(t, "-x", { status: "removed" })]).pass).toBe(false);
		expect(run([file(t, "-x", { additions: 0, deletions: 1 })]).pass).toBe(false);
		expect(run([file(t, "+it.skip('x')")]).pass).toBe(false);
		expect(run([file("README.md", undefined, { patch: undefined })]).pass).toBe(false);
	});

	it.each([
		{ user: { id: 1 } },
		{ head: { repo: { id: 2 }, ref: "claude/x", sha: "abc" } },
		{ head: { repo: null, ref: "claude/x", sha: "abc" } },
		{ head: { repo, ref: "fix/x", sha: "abc" } },
		{ base: { repo, ref: "other" } },
		{ draft: true },
		{ state: "closed" },
		{ mergeable: false },
		{ labels: [{ name: "needs-you" }] },
		{ changed_files: 101 },
	])("stops a PR with %j", (pr) => expect(run([file("README.md")], pr).pass).toBe(false));

	it("stops a big PR", () => {
		expect(run([file("README.md", "+x", { changes: 401 })]).pass).toBe(false);
		expect(run(Array.from({ length: 13 }, (_, i) => file(`docs/${i}.md`))).pass).toBe(false);
	});

	it("waits for missing or running checks, and stops on a failed one", () => {
		expect(run([file("README.md")], {}, green.slice(1))).toMatchObject({ pass: false, reasons: [], waiting: [REQUIRED_CHECKS[0]] });
		const rerun = [...green, { id: 99, name: REQUIRED_CHECKS[0], status: "completed", conclusion: "failure" }];
		expect(run([file("README.md")], {}, rerun)).toMatchObject({ pass: false, reasons: [`${REQUIRED_CHECKS[0]}: failure`] });
	});
});
