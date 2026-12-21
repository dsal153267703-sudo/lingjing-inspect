/** Match a durable Guard shutdown to the current boot and, if present, its Agent claim. */
import type { AgentAuditEvent } from "../agent-store.js";

const SHUTDOWN_PAIR_WINDOW_MS = 3_000;

function detailOf(event: AgentAuditEvent): Record<string, unknown> | null {
	try {
		const value: unknown = JSON.parse(event.detailJson);
		return typeof value === "object" && value !== null && !Array.isArray(value)
			? (value as Record<string, unknown>)
			: null;
	} catch {
		return null;
	}
}

export function isGuardConfirmedShutdown(
	event: AgentAuditEvent,
	expectedBootId?: string,
	expectedGuardSessionNonce?: string,
): boolean {
	if (event.eventType !== "host_shutdown") return false;
	const detail = detailOf(event);
	return (
		detail?.source === "guard" &&
		detail.reportSource === "guard_http_v2" &&
		detail.guardKeyVersion === 2 &&
		(expectedGuardSessionNonce === undefined ||
			(/^[a-f0-9]{32}$/.test(expectedGuardSessionNonce) && detail.guardSessionNonce === expectedGuardSessionNonce)) &&
		typeof detail.guardWalSequence === "number" &&
		Number.isSafeInteger(detail.guardWalSequence) &&
		detail.guardWalSequence > 0 &&
		typeof detail.guardWalSignature === "string" &&
		/^[a-f0-9]{64}$/.test(detail.guardWalSignature) &&
		typeof detail.bootId === "string" &&
		detail.bootId.length > 0 &&
		(expectedBootId === undefined || detail.bootId === expectedBootId)
	);
}

/**
 * An Agent claim can arrive after the Guard HTTPS event during a real host
 * shutdown. Only the adjacent, same-shutdown WAL pair may cross that ordering;
 * an older Guard event cannot be reused by a later, unrelated Agent claim.
 */
export function guardCorroboratesLatestClaim(
	guard: AgentAuditEvent,
	latestClaim: AgentAuditEvent | undefined,
): boolean {
	if (!latestClaim) return true;
	const claim = detailOf(latestClaim);
	if (latestClaim.eventType !== "host_shutdown" || claim?.source !== "agent" || claim.reportSource !== "agent_ws") {
		return guard.recordedAt >= latestClaim.recordedAt;
	}
	const confirmed = detailOf(guard);
	if (!confirmed || !isGuardConfirmedShutdown(guard)) return false;
	// Guard and Agent have independent WALs: sequence adjacency is no longer meaningful.
	// Bind the independent proof to the same boot and a narrow event-time window.
	if (confirmed.bootId !== claim.bootId) return false;
	const occurredGap = Math.abs(guard.occurredAt - latestClaim.occurredAt);
	const recordedGap = Math.abs(guard.recordedAt - latestClaim.recordedAt);
	return occurredGap <= SHUTDOWN_PAIR_WINDOW_MS && recordedGap <= SHUTDOWN_PAIR_WINDOW_MS;
}
