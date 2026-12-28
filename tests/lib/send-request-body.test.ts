// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

import { describe, expect, it } from "vitest";
import { buildQuotedReplyBlock, textToHtml } from "../../workers/lib/email-helpers";
import { checkSendRequestBody } from "../../workers/lib/send-request-body";

describe("checkSendRequestBody", () => {
	it("takes simple HTML and lists every link once", () => {
		const links = Array.from({ length: 60 }, (_, i) => `<a href='https://n${i}.example/?a=1&amp;b=2'>x</a>`).join("");
		const res = checkSendRequestBody(
			`<div style="font-family:'Segoe UI'"><p>Hi<br/>you &lt;3</p><a href="mailto:a@b.example">me</a>${links}${links}</div>`,
		);
		expect(res.ok && res.links).toHaveLength(61);
		expect(res.ok && res.links[1]).toBe("https://n0.example/?a=1&b=2");
	});

	it("takes the bodies the server builds itself", () => {
		const quote = buildQuotedReplyBlock({ date: "2026-01-01", sender: '"A" <a@b.example>', body: "<!-- x --><b>1 < 2</b>" });
		expect(checkSendRequestBody(textToHtml("a < b\n<style>") + quote)).toEqual({ ok: true, links: [] });
	});

	it.each([
		"<!--[if mso]><p>x</p><![endif]-->",
		"<style>p::before{content:'x'}</style>",
		"<STYLE >x</STYLE>",
		"<p>a < b</p>",
		"<p",
		"<img src='https://a.example/x.png'>",
		"<svg><a href='https://a.example'>x</a></svg>",
		"<p onclick='x'>x</p>",
		"<p style='display:none'>x</p>",
		"<p style='background:u\\72l(x)'>x</p>",
		"<p style='displa&#121;:none'>x</p>",
		"<a href=https://a.example>x</a>",
		"<a href='//a.example'>x</a>",
		"<a href='https&#58;//a.example'>x</a>",
		"<a href='https://a.example&sol;b'>x</a>",
		"<a href='java\nscript:x'>x</a>",
		"<a href='https://a.example' href='https://b.example'>x</a>",
		"<a href='https://a.example'title='x'>x</a>",
		"<a/href='https://a.example'>x</a>",
	])("refuses %s", (html) => {
		expect(checkSendRequestBody(`<p>Hi</p>${html}`)).toMatchObject({ ok: false });
	});

	it("stays quick on a long hostile body", () => {
		const start = performance.now();
		checkSendRequestBody(`<a${" ".repeat(200_000)}`);
		checkSendRequestBody(`<a${" x".repeat(100_000)}`);
		expect(performance.now() - start).toBeLessThan(1000);
	});
});
