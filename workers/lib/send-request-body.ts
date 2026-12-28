// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

/**
 * What HTML a send request (#790) may hold. The approval page and the
 * recipient's mail app don't render every kind of HTML the same way, so a
 * request takes only a small set of tags that they do. Anything else is
 * refused, never cleaned up: the client gets a reason and can write it again.
 */

const TAGS = new Set(
	(
		"a b blockquote br center code div em font h1 h2 h3 h4 h5 h6 hr i li ol p pre s small " +
		"span strong sub sup table tbody td tfoot th thead tr u ul"
	).split(" "),
);
const ATTRIBUTES = new Set(
	(
		"align bgcolor border cellpadding cellspacing color colspan dir face height href lang rel " +
		"rowspan size start style target title valign width"
	).split(" "),
);
/** CSS that hides or swaps content, loads something, or is written so a check can miss it. */
const STYLE_REFUSED = /[\\&]|\/\*|url|image|content|display|visibility|opacity|mso-/i;
/** One attribute, right after the tag name or the attribute before it. */
const ATTRIBUTE = /\s+([a-z][a-z-]*)\s*=\s*(?:"([^"<>]*)"|'([^'<>]*)')/iy;
const TAG_NAME = /<\/?([a-z][a-z0-9]*)/iy;
const TAG_END = /\s*\/?>/y;

export type CheckedBody = { ok: true; links: string[] } | { ok: false; error: string };

function refuse(what: string): CheckedBody {
	return { ok: false, error: `Nothing was sent. ${what} Write the email with simple HTML and ask again.` };
}

/** Check a body, and list where every link in it goes. */
export function checkSendRequestBody(html: string): CheckedBody {
	const links = new Set<string>();
	let at = html.indexOf("<");
	while (at !== -1) {
		TAG_NAME.lastIndex = at;
		const tag = TAG_NAME.exec(html)?.[1].toLowerCase();
		if (!tag) return refuse('The email has a comment or a stray "<" (write it as &lt;).');
		if (!TAGS.has(tag)) return refuse(`The <${tag}> tag isn't allowed.`);

		let pos = TAG_NAME.lastIndex;
		const seen = new Set<string>();
		for (;;) {
			ATTRIBUTE.lastIndex = pos;
			const match = ATTRIBUTE.exec(html);
			if (!match) break;
			pos = ATTRIBUTE.lastIndex;
			const name = match[1].toLowerCase();
			const value = match[2] ?? match[3] ?? "";
			if (!ATTRIBUTES.has(name) || seen.has(name)) return refuse(`The "${name}" attribute isn't allowed there.`);
			seen.add(name);
			if (name === "style" && STYLE_REFUSED.test(value)) {
				return refuse("A style hides content, loads something or uses special characters.");
			}
			if (name === "href") {
				const link = readLink(value);
				if (!link) return refuse("A link must be a plain https, http or mailto address.");
				links.add(link);
			}
		}
		TAG_END.lastIndex = pos;
		if (!TAG_END.test(html)) return refuse(`A <${tag}> tag is not written correctly (quote every attribute value).`);
		at = html.indexOf("<", TAG_END.lastIndex);
	}
	return { ok: true, links: [...links] };
}

/** The address a link opens, in the form a browser would use, or null when it isn't a plain one. */
function readLink(value: string): string | null {
	const href = value.trim().replaceAll("&amp;", "&");
	// An entity could spell a different address than the one a person reads.
	if (/&#|&[a-z0-9]+;|[\s\\]/i.test(href) || !/^(https?:\/\/|mailto:)/i.test(href)) return null;
	try {
		return new URL(href).href;
	} catch {
		return null;
	}
}
