import { describe, expect, it } from "vitest";
import { finalExtension } from "../../workers/intel/attachment-checks";
import { extractExtension } from "../../workers/security/attachments";

describe("trailing dot/space filename extension (CWE-434)", () => {
	it("extractExtension ignores trailing dots and spaces", () => {
		expect(extractExtension("invoice.exe.")).toBe("exe");
		expect(extractExtension("invoice.exe. .")).toBe("exe");
		expect(extractExtension("invoice.exe")).toBe("exe");
	});

	it("finalExtension ignores trailing dots and spaces", () => {
		expect(finalExtension("invoice.exe.")).toBe("exe");
		expect(finalExtension("invoice.exe. ")).toBe("exe");
		expect(finalExtension("invoice.exe")).toBe("exe");
	});
});
