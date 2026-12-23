import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { decodeAgentDownFrame, decodeAgentUpFrame, encodeAgentFrame } from "../src/endpoint/agent-protocol.ts";

interface SharedWireFrames {
	up: unknown[];
	down: unknown[];
}

function loadGoWireFixtures(): SharedWireFrames {
	const path = new URL("../../agent/internal/protocol/testdata/valid-frames.json", import.meta.url);
	const parsed: unknown = JSON.parse(readFileSync(path, "utf8"));
	if (typeof parsed !== "object" || parsed === null || !("up" in parsed) || !("down" in parsed)) {
		throw new Error("Invalid Go wire fixture envelope");
	}
	if (!Array.isArray(parsed.up) || !Array.isArray(parsed.down)) {
		throw new Error("Invalid Go wire fixture frame arrays");
	}
	return { up: parsed.up, down: parsed.down };
}

describe("Go and TypeScript endpoint wire contract", () => {
	it("decodes every Go-owned uplink and downlink fixture with the strict TS schemas", () => {
		const frames = loadGoWireFixtures();
		expect(frames.up).toHaveLength(10); // exit_verify (online/offline) and result (legacy + sha256 verified)
		expect(frames.down).toHaveLength(7); // includes job_ack for zero-error job delivery
		for (const frame of frames.up) {
			const encoded = encodeAgentFrame(frame);
			expect(encoded.ok).toBe(true);
			if (encoded.ok) expect(decodeAgentUpFrame(encoded.text)).toEqual(frame);
		}
		for (const frame of frames.down) {
			const encoded = encodeAgentFrame(frame);
			expect(encoded.ok).toBe(true);
			if (encoded.ok) expect(decodeAgentDownFrame(encoded.text)).toEqual(frame);
		}
	});
});
