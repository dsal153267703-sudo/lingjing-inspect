/** Shared cryptographic helpers and constants for Agent/Guard WAL verification and presence staleness. */
import { createHmac, timingSafeEqual } from "node:crypto";
import type { AgentAuditEvent } from "../agent-store.js";

export const AGENT_STALE_MS = 35_000;
export const GUARD_BEARER_DOMAIN = "GUARD_HTTP_BEARER_V2";
export const AUDIT_WAL_DOMAIN = "SENTINEL-AUDIT-v1\n";

export function canonicalAuditDetail(
	detail: Record<string, string | number | boolean | null>,
): Record<string, string | number | boolean | null> {
	return Object.fromEntries(Object.entries(detail).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)));
}

/** Mirrors Go encoding/json HTML/line-separator escaping for deterministic cross-language HMAC signing. */
export function encodeSignedWalPayload(input: {
	seq: number;
	prev: string;
	agentId: string;
	eventId: string;
	eventType: string;
	occurredAt: number;
	detail: Record<string, string | number | boolean | null>;
}): string {
	return JSON.stringify({
		seq: input.seq,
		prev: input.prev,
		agentId: input.agentId,
		eventId: input.eventId,
		eventType: input.eventType,
		occurredAt: input.occurredAt,
		detail: canonicalAuditDetail(input.detail),
	}).replace(/[<>&\u2028\u2029]/g, (char) => `\\u${char.charCodeAt(0).toString(16).padStart(4, "0")}`);
}

export function verifyWalSignature(
	secret: Buffer,
	input: {
		seq: number;
		prev: string;
		agentId: string;
		eventId: string;
		eventType: string;
		occurredAt: number;
		detail: Record<string, string | number | boolean | null>;
		signature: string;
	},
): boolean {
	if (!/^[a-f0-9]{64}$/.test(input.signature)) return false;
	const expected = createHmac("sha256", secret).update(AUDIT_WAL_DOMAIN).update(encodeSignedWalPayload(input)).digest();
	const offered = Buffer.from(input.signature, "hex");
	return offered.length === expected.length && timingSafeEqual(offered, expected);
}

export function deriveGuardBearer(secret: Buffer): Buffer {
	return createHmac("sha256", secret).update(GUARD_BEARER_DOMAIN).digest();
}

export function verifyGuardBearer(secret: Buffer, offered: string): boolean {
	if (!/^[a-f0-9]{64}$/.test(offered)) return false;
	const expected = deriveGuardBearer(secret);
	const supplied = Buffer.from(offered, "hex");
	return supplied.length === expected.length && timingSafeEqual(supplied, expected);
}

export function auditEventSeverity(eventType: string): AgentAuditEvent["severity"] {
	if (eventType === "guard_detected_kill" || eventType === "tamper_detected" || eventType === "abnormal_offline") {
		return "critical";
	}
	if (eventType === "abnormal_exit_attempt" || eventType === "offline_exit_reported") {
		return "high";
	}
	if (eventType === "exit_code_wrong") return "medium";
	return "info";
}
