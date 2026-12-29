// Copyright (c) 2026 Cloudflare, Inc.
// Licensed under the Apache 2.0 license found in the LICENSE file or at:
//     https://opensource.org/licenses/Apache-2.0

import DOMPurify from "dompurify";
import { useCallback, useEffect, useRef, useState } from "react";
import { useUIStore } from "~/hooks/useUIStore";
import { escapeHtml, looksLikeHtml } from "shared/html-text";

interface EmailIframeProps {
	body: string;
	/** When true, iframe auto-sizes to content height instead of filling parent */
	autoSize?: boolean;
	/** Called when the analyst clicks a link inside the rendered email body.
	 *  The iframe never navigates; the parent decides what to show instead. */
	onLinkClick?: (href: string) => void;
	/** Flagged mail: strip links of their styling and print where each one goes. */
	defuseLinks?: boolean;
}

// Email-body design system, intentionally distinct from the app tokens because
// the PhishSOC oklch tokens are not reachable past the CSP boundary inside the
// sandboxed iframe. Hex values approximate the corresponding `--paper` /
// `--ink` tokens for each theme so unstyled email bodies blend with the chrome.
const EMAIL_PALETTES = {
	light: {
		bg: "#ffffff",
		text: "#1a1a1a",
		link: "#2563eb",
		quoteBorder: "#d1d5db",
		quoteText: "#6b7280",
		preBg: "#f3f4f6",
		warn: "#a3261d",
	},
	dark: {
		bg: "#1a1816",
		text: "#ebe9e3",
		link: "#60a5fa",
		quoteBorder: "#3a352d",
		quoteText: "#968f80",
		preBg: "#29241e",
		warn: "#f2988c",
	},
} as const;

/** Parses a CSS color the browser has normalized into `[r, g, b, a]`.
 *  Handles hex and `rgb()`/`rgba()`; anything else returns null. */
function parseCssColor(value: string): [number, number, number, number] | null {
	const v = value.trim().toLowerCase();
	const hex = /^#([0-9a-f]{3,4}|[0-9a-f]{6}|[0-9a-f]{8})$/.exec(v);
	if (hex) {
		let h = hex[1];
		if (h.length <= 4) h = [...h].map((c) => c + c).join("");
		const n = (i: number) => Number.parseInt(h.slice(i, i + 2), 16);
		return [n(0), n(2), n(4), h.length === 8 ? n(6) / 255 : 1];
	}
	const rgb = /^rgba?\(\s*([\d.]+)[\s,]+([\d.]+)[\s,]+([\d.]+)(?:[\s,/]+([\d.]+%?))?\s*\)$/.exec(v);
	if (rgb) {
		const alpha = rgb[4] === undefined
			? 1
			: rgb[4].endsWith("%") ? Number.parseFloat(rgb[4]) / 100 : Number.parseFloat(rgb[4]);
		return [Number(rgb[1]), Number(rgb[2]), Number(rgb[3]), alpha];
	}
	return null;
}

function relativeLuminance([r, g, b]: [number, number, number, number]): number {
	const lin = (c: number) => {
		const s = c / 255;
		return s <= 0.03928 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
	};
	return 0.2126 * lin(r) + 0.7152 * lin(g) + 0.0722 * lin(b);
}

// Relative luminance of the dark palette background, for contrast checks.
const DARK_BG_LUMINANCE = relativeLuminance(parseCssColor(EMAIL_PALETTES.dark.bg)!);

/**
 * True when an email-set text color would fail WCAG AA (4.5:1) against the
 * dark palette background. Values we can't parse (named colors, hsl(), ...)
 * count as unreadable so the email falls back to its own light canvas, which
 * is the direction that never hides text. Fully transparent colors are ignored.
 */
function isUnreadableOnDark(value: string): boolean {
	const v = value.trim().toLowerCase();
	if (!v || v === "inherit" || v === "initial" || v === "unset" || v === "currentcolor") {
		return false;
	}
	if (v === "white" || v === "transparent") return false;
	const rgba = parseCssColor(v);
	if (!rgba) return true;
	if (rgba[3] === 0) return false;
	return (relativeLuminance(rgba) + 0.05) / (DARK_BG_LUMINANCE + 0.05) < 4.5;
}

/**
 * True when the sanitized email HTML was designed for a light canvas: it
 * paints its own background via an inline `style` background/background-color
 * or a `bgcolor` attribute (#711), or it sets a text color (inline `color` or
 * `<font color>`) too dark to read on the dark palette. Without the second
 * check, a sender's inline `color:#222` survives while the dark palette swaps
 * out the white canvas it was written against, leaving near-black text on a
 * near-black background. Links are skipped: the palette restyles them anyway
 * and an email that only colors its links still reads fine in dark mode.
 * Runs on `cleanBody` (post-DOMPurify) so only styling that actually
 * reaches the iframe counts — `<style>` blocks are already stripped and
 * never considered.
 */
function emailNeedsLightCanvas(html: string): boolean {
	if (!html) return false;
	const doc = new DOMParser().parseFromString(html, "text/html");
	for (const el of doc.body.querySelectorAll<HTMLElement>("[style], [bgcolor], font[color]")) {
		if (el.hasAttribute("bgcolor")) return true;
		if (el.style.backgroundColor) return true;
		if (el.closest("a")) continue;
		if (el.style.color && isUnreadableOnDark(el.style.color)) return true;
		const fontColor = el.tagName === "FONT" ? el.getAttribute("color") : null;
		if (fontColor && isUnreadableOnDark(fontColor)) return true;
	}
	return false;
}

/**
 * Writes the real host after every link and marks it, so a "Sign in" button in
 * flagged mail stops looking like one. Runs on sanitized HTML; the host goes in
 * as text, and an address that can't be read is called out as such.
 */
function markLinks(html: string): string {
	const doc = new DOMParser().parseFromString(html, "text/html");
	for (const a of doc.body.querySelectorAll("a[href]")) {
		let host = "unreadable address";
		try {
			const url = new URL(a.getAttribute("href") ?? "");
			host = url.hostname || url.protocol.replace(":", " link");
		} catch {
			/* keep the fallback */
		}
		const tag = doc.createElement("span");
		tag.className = "pp-link-host";
		tag.textContent = ` → ${host}`;
		// An inline style marked !important would beat ours.
		for (const el of [a, ...a.querySelectorAll("*")]) el.removeAttribute("style");
		a.classList.add("pp-link-off");
		a.appendChild(tag);
	}
	return doc.body.innerHTML;
}

/**
 * Renders email HTML inside a sandboxed iframe.
 *
 * Security model:
 * - DOMPurify sanitises the HTML before injection.
 * - The iframe sandbox does NOT include `allow-same-origin`, so even if
 *   DOMPurify has a bypass the attacker's code runs in an opaque origin
 *   with no access to the parent page's cookies, DOM, or API.
 * - Because the iframe is cross-origin we cannot read `contentDocument`
 *   for auto-sizing. Instead, the injected HTML includes a tiny inline
 *   script that posts its body height to the parent via `postMessage`.
 *   The `allow-scripts` flag is required for this, but scripts inside
 *   the opaque-origin sandbox cannot access anything useful.
 * - A strict CSP meta tag blocks external resource loads inside the
 *   iframe as a defense-in-depth layer.
 */
export default function EmailIframe({ body, autoSize, onLinkClick, defuseLinks }: EmailIframeProps) {
	const iframeRef = useRef<HTMLIFrameElement>(null);
	const [height, setHeight] = useState(autoSize ? 100 : 0);
	const theme = useUIStore((s) => s.theme);

	// Listen for messages from the sandboxed iframe (height reports + link clicks)
	const handleMessage = useCallback(
		(event: MessageEvent) => {
			// Only accept messages from our own iframe
			if (event.source !== iframeRef.current?.contentWindow) return;
			if (!event.data || typeof event.data !== "object") return;

			if (
				autoSize &&
				event.data.__emailIframeHeight &&
				typeof event.data.height === "number" &&
				event.data.height > 0
			) {
				setHeight(event.data.height);
			}

			if (
				event.data.__emailLinkClick &&
				typeof event.data.href === "string" &&
				event.data.href
			) {
				onLinkClick?.(event.data.href);
			}
		},
		[autoSize, onLinkClick],
	);

	useEffect(() => {
		window.addEventListener("message", handleMessage);
		return () => window.removeEventListener("message", handleMessage);
	}, [handleMessage]);

	useEffect(() => {
		const iframe = iframeRef.current;
		if (!iframe || !body) return;

		// No stored content-type flag (#708): a body with no HTML-tag-shaped
		// substring is plain text. Escape it before it reaches DOMPurify (escaping
		// after sanitize would double-escape genuine HTML) and wrap it so
		// `white-space: pre-wrap` preserves newlines/blank lines while still
		// soft-wrapping long lines. Bodies that look like HTML are sanitized
		// unmodified, exactly as before.
		const sanitizeInput = looksLikeHtml(body)
			? body
			: `<div style="white-space: pre-wrap;">${escapeHtml(body)}</div>`;

		const cleanBody = DOMPurify.sanitize(sanitizeInput, {
			USE_PROFILES: { html: true },
			FORBID_TAGS: ["style"],
			ADD_ATTR: ["target"],
			FORCE_BODY: true,
		});

		// Parsing and printing HTML can change it, so what comes back is sanitized again.
		const shownBody = defuseLinks
			? DOMPurify.sanitize(markLinks(cleanBody), { USE_PROFILES: { html: true }, FORCE_BODY: true })
			: cleanBody;

		const padding = autoSize ? "0" : "24px";

		// Height-reporting script: sends body.scrollHeight to the parent.
		// Runs inside the opaque-origin sandbox so it has zero access to
		// the parent page — it can only postMessage.
		const heightScript = autoSize
			? `<script>
				function reportHeight() {
					var h = document.body.scrollHeight;
					if (h > 0) parent.postMessage({ __emailIframeHeight: true, height: h }, "*");
				}
				reportHeight();
				setTimeout(reportHeight, 50);
				setTimeout(reportHeight, 150);
				setTimeout(reportHeight, 400);
				setTimeout(reportHeight, 1200);
				setTimeout(reportHeight, 3000);
				// A rotated phone or a late image reflows the text; without this the end is
				// cut off. Width only: a height in vh would grow on every report.
				var width = innerWidth;
				addEventListener("resize", function() {
					if (innerWidth === width) return;
					width = innerWidth;
					reportHeight();
				});
				document.addEventListener("load", reportHeight, true);
			<\/script>`
			: "";

		// Link-interception script: prevents anchor navigation and posts the
		// href to the parent so it can show the safe link inspector. The
		// sandbox no longer grants allow-popups or
		// allow-top-navigation-by-user-activation, so navigation is already
		// blocked at the sandbox level — this script surfaces the clicked URL.
		const linkScript = `<script>
			document.addEventListener("click", function(e) {
				var el = e.target;
				while (el && el.tagName !== "A") el = el.parentElement;
				if (!el) return;
				e.preventDefault();
				var href = el.href;
				if (href) parent.postMessage({ __emailLinkClick: true, href: href }, "*");
			}, true);
		<\/script>`;

		// Use srcdoc so the iframe is truly sandboxed (no same-origin access).
		// We can't use doc.write() because that requires allow-same-origin.
		// An email that paints its own light background or sets its own dark
		// text color renders unreadable in dark mode unless it's shown in the
		// light palette it was designed for (#711).
		const useDarkPalette = theme === "dark" && !emailNeedsLightCanvas(cleanBody);
		const palette = EMAIL_PALETTES[useDarkPalette ? "dark" : "light"];
		iframe.srcdoc = `<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data: cid: https:; script-src 'unsafe-inline';">
<style>
* { box-sizing: border-box; }
html {
	background: ${palette.bg};
	color-scheme: ${useDarkPalette ? "dark" : "light"};
}
body {
	font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
	font-size: 14px;
	line-height: 1.6;
	color: ${palette.text};
	background: ${palette.bg};
	padding: ${padding};
	margin: 0;
	word-wrap: break-word;
	overflow-wrap: break-word;
	${autoSize ? "overflow: hidden;" : ""}
}
[style*="position: fixed"], [style*="position:fixed"], [style*="position: absolute"], [style*="position:absolute"] {
	position: relative !important;
}
a { color: ${palette.link}; }
.pp-link-off, .pp-link-off * {
	all: revert !important;
	color: ${palette.warn} !important;
	background: none !important;
	font: inherit !important;
	text-decoration: underline dotted !important;
	overflow-wrap: anywhere;
}
.pp-link-host { font-weight: 600 !important; }
img { max-width: 100%; height: auto; }
blockquote {
	border-left: 3px solid ${palette.quoteBorder};
	padding-left: 1em;
	margin-left: 0;
	color: ${palette.quoteText};
}
pre {
	background: ${palette.preBg};
	padding: 12px;
	border-radius: 6px;
	overflow-x: auto;
	font-size: 13px;
}
table { border-collapse: collapse; max-width: 100%; }
td, th { padding: 4px 8px; }
p { margin: 4px 0; }
h1, h2, h3 { margin: 8px 0 4px; }
ul, ol { padding-left: 20px; margin: 4px 0; }
</style>
</head>
<body>${shownBody}${heightScript}${linkScript}</body>
</html>`;
	}, [body, autoSize, theme, defuseLinks]);

	return (
		<iframe
			ref={iframeRef}
			className={`block w-full border-0 ${autoSize ? "pp-mail-in" : ""}`}
			style={autoSize ? { height: `${height}px` } : { height: "100%" }}
			sandbox="allow-scripts"
			title="Email content"
		/>
	);
}
