// Copyright (c) 2026 Cloudflare, Inc.
// Licensed under the Apache 2.0 license found in the LICENSE file or at:
//     https://opensource.org/licenses/Apache-2.0

import {
	index,
	type RouteConfig,
	route,
} from "@react-router/dev/routes";

export default [
	index("routes/home.tsx"),
	route("mailboxes", "routes/mailboxes.tsx"),
	route("settings", "routes/org-settings.tsx"),
	route("acl-overview", "routes/org-acl-overview.tsx"),
	route("domains", "routes/domains-list.tsx"),
	route("domains/:domain", "routes/domain-detail.tsx"),
	route("domains/:domain/settings", "routes/domain-settings.tsx"),
	route("search", "routes/search-results-org.tsx"),
	route("today", "routes/today.tsx"),
	route("inbox", "routes/unified-inbox.tsx"),
	route("mailbox/:mailboxId", "routes/mailbox.tsx", [
		index("routes/mailbox-index.tsx"),
		route("dashboard", "routes/dashboard.tsx"),
		route("emails/:folder", "routes/email-list.tsx"),
		route("settings", "routes/settings.tsx"),
		route("search", "routes/search-results.tsx"),
		route("dmarc", "routes/dmarc.tsx"),
		route("tlsrpt", "routes/tlsrpt.tsx"),
		route("cases", "routes/cases.tsx"),
		route("cases/:caseId", "routes/case-detail.tsx"),
		route("send-requests", "routes/send-requests.tsx"),
		route("send-requests/:requestId", "routes/send-request.tsx"),
		route("hub", "routes/hub.tsx"),
	]),
	route("*", "routes/not-found.tsx"),
] satisfies RouteConfig;
