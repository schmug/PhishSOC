// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

import { useQuery } from "@tanstack/react-query";
import api from "~/services/api";
import { queryKeys } from "./keys";

/** The build this page was loaded from. React Router puts it in the page. */
function loadedVersion(): string | undefined {
	return (window as { __reactRouterManifest?: { version?: string } }).__reactRouterManifest?.version;
}

/**
 * True once the server has a newer app than the one on screen. An app left
 * open on a phone never loads a page by itself, so it asks each time it comes
 * back to the front, and every 15 minutes while it is in view.
 */
export function useHasNewVersion(): boolean {
	const { data } = useQuery({
		queryKey: queryKeys.version,
		queryFn: () => api.getVersion(),
		// The dev server makes up a new version on every edit.
		enabled: !import.meta.env.DEV,
		staleTime: Number.POSITIVE_INFINITY,
		refetchOnWindowFocus: "always",
		refetchInterval: 15 * 60 * 1000,
	});
	const loaded = data && loadedVersion();
	return !!loaded && data.version !== loaded;
}
