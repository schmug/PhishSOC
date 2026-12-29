// Copyright (c) 2026 schmug. Licensed under the Apache 2.0 license.

/**
 * A sender's full address with the domain in the stronger colour: the domain is
 * the part that tells a real sender from a lookalike. It wraps, never truncates.
 */
export default function SenderAddress({ address }: { address: string }) {
	const at = address.lastIndexOf("@");
	if (at < 1) return <span className="break-all">{address}</span>;
	return (
		<span className="break-all font-normal text-ink-2" title={address}>
			{address.slice(0, at)}
			<span className="font-semibold text-ink">{address.slice(at)}</span>
		</span>
	);
}
