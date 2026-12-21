/** Manager-side exit approval. The eight-digit code is never sent to an endpoint. */
import { createHmac, randomBytes, randomInt } from "node:crypto";
import type { createAgentStore } from "../agent-store.js";
import type { AgentDownFrame, AgentUpFrame, ExitPermit } from "./agent-protocol.js";

type ExitVerifyFrame = Extract<AgentUpFrame, { t: "exit_verify" }>;
type ExitReply = Extract<AgentDownFrame, { t: "exit_approved" | "exit_denied" }>;
type ExitNotice = Extract<AgentDownFrame, { t: "exit_grant_notice" }>;
type Store = ReturnType<typeof createAgentStore>;
type Authorization = ReturnType<Store["createExitAuthorization"]>;
type Page = { limit?: number; offset?: number };

export interface OnlineExitApproval {
	agentId: string;
	approvedBy: string;
	reason: string;
}
export interface OnlineExitGrant {
	authorization: Authorization;
	/** Display once to the authenticated administrator, never to the endpoint. */
	code: string;
	notice: ExitNotice;
}
export interface OfflineExitRequest extends OnlineExitApproval {
	challenge: string;
}
export interface OfflineExitCode {
	agentId: string;
	challenge: string;
	code: string;
	window: number;
	expiresAt: number;
}

const agentIdPattern = /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,159}$/;
const challengePattern = /^[A-Z0-9]{6}$/;

function validApproval(input: OnlineExitApproval): OnlineExitApproval {
	if (typeof input.agentId !== "string" || !agentIdPattern.test(input.agentId)) {
		throw new Error("Invalid agent ID");
	}
	if (typeof input.approvedBy !== "string" || typeof input.reason !== "string") {
		throw new Error("Invalid exit approval");
	}
	const approvedBy = input.approvedBy.trim();
	const reason = input.reason.trim();
	if (!approvedBy || approvedBy.length > 256 || !reason || reason.length > 2048) {
		throw new Error("Invalid exit approval");
	}
	return { agentId: input.agentId, approvedBy, reason };
}

/** Go's exitauth.OfflineCode: HMAC-SHA256 and RFC-4226 dynamic truncation. */
export function calculateOfflineCode(secret: Buffer, agentId: string, challenge: string, window: number): string {
	if (
		secret.length !== 32 ||
		!agentIdPattern.test(agentId) ||
		!challengePattern.test(challenge) ||
		!Number.isSafeInteger(window) ||
		window < 0
	) {
		throw new Error("Invalid offline challenge input");
	}
	const mac = createHmac("sha256", secret).update(`OFFLINE_EXIT|${agentId}|${challenge}|${window}`).digest();
	const offset = (mac.at(-1) ?? 0) & 0x0f;
	return ((mac.readUInt32BE(offset) & 0x7fffffff) % 100_000_000).toString().padStart(8, "0");
}

export class AgentExitAuth {
	readonly #store: Store;

	constructor(store: Store) {
		this.#store = store;
	}

	approveOnline(input: OnlineExitApproval): OnlineExitGrant {
		const { agentId, approvedBy, reason } = validApproval(input);
		if (!this.#store.getAgent(agentId)) throw new Error("Agent is not registered");
		// A new approval invalidates every previous pending code for this endpoint.
		let offset = 0;
		for (;;) {
			const previous = this.#store.listExitAuthorizations(agentId, { limit: 500, offset });
			for (const authorization of previous) {
				if (authorization.status === "pending") this.#store.revokeExitAuthorization(authorization.id);
			}
			if (previous.length < 500) break;
			offset += previous.length;
		}
		const code = randomInt(0, 100_000_000).toString().padStart(8, "0");
		const authorization = this.#store.createExitAuthorization({
			agentId,
			approvedBy,
			reason,
			code,
			expiresAt: Date.now() + 300_000,
		});
		return {
			authorization,
			code,
			notice: { t: "exit_grant_notice", authId: authorization.id, expiresAt: authorization.expiresAt },
		};
	}

	verifyExit(agentId: string, frame: ExitVerifyFrame): ExitReply {
		const denied = (reason: string, lockedUntil?: number): ExitReply => ({
			t: "exit_denied",
			reqId: frame.reqId,
			reason,
			...(lockedUntil === undefined ? {} : { lockedUntil }),
		});
		if (frame.mode !== "online" || !frame.authId) return denied("Offline challenges are verified locally");
		const authorization = this.#store.getExitAuthorization(frame.authId);
		if (!authorization || authorization.agentId !== agentId) return denied("Invalid exit authorization");
		const agent = this.#store.getAgent(agentId);
		if (!agent) return denied("Agent is not registered");
		const secret = this.#store.decryptGuardSecret(agentId);
		if (!secret || secret.length !== 32) {
			secret?.fill(0);
			return denied("Guard secret is unavailable");
		}
		try {
			const result = this.#store.verifyExitCode(authorization.id, frame.code);
			if (!result.ok) {
				if (authorization.status === "pending" && (result.status === "pending" || result.status === "locked")) {
					this.#store.appendAudit({
						agentId,
						hostname: agent.hostname,
						eventType: "exit_code_wrong",
						severity: result.status === "locked" ? "critical" : "high",
						detailJson: JSON.stringify({
							authId: authorization.id,
							attempts: result.attempts,
							locked: result.status === "locked",
						}),
						occurredAt: Date.now(),
					});
				}
				if (result.status === "locked") return denied("Exit code locked after five failures");
				if (result.status === "expired") return denied("Exit authorization expired");
				return denied("Invalid exit code or authorization");
			}
			const expiresAt = Date.now() + 60_000;
			const nonce = randomBytes(16).toString("hex");
			const exitPermit: ExitPermit = {
				agentId,
				authId: authorization.id,
				expiresAt,
				nonce,
				signature: createHmac("sha256", secret)
					.update(`EXIT_PERMIT|${agentId}|${authorization.id}|${expiresAt}|${nonce}`)
					.digest("hex"),
			};
			// A permit delivered to the Agent is not proof that its independent Guard
			// consumed it. Keep the endpoint protected until a Guard-v2 signed WAL ack.
			this.#store.appendAudit({
				agentId,
				hostname: agent.hostname,
				eventType: "exit_permit_issued",
				severity: "info",
				detailJson: JSON.stringify({
					authId: authorization.id,
					approvedBy: authorization.approvedBy,
					reason: authorization.reason,
					permitNonce: nonce,
					bootId: agent.lastBootId,
					expiresAt,
				}),
				occurredAt: Date.now(),
			});
			return { t: "exit_approved", reqId: frame.reqId, exitPermit };
		} finally {
			secret.fill(0);
		}
	}

	calculateOffline(input: OfflineExitRequest): OfflineExitCode {
		const { agentId, approvedBy, reason } = validApproval(input);
		const challenge = input.challenge;
		if (typeof challenge !== "string" || !challengePattern.test(challenge)) {
			throw new Error("Invalid offline challenge");
		}
		const agent = this.#store.getAgent(agentId);
		if (!agent) throw new Error("Agent is not registered");
		const secret = this.#store.decryptGuardSecret(agentId);
		if (!secret) throw new Error("Guard secret is unavailable");
		try {
			const now = Date.now();
			const window = Math.floor(now / 300_000);
			const expiresAt = (window + 2) * 300_000;
			const code = calculateOfflineCode(secret, agentId, challenge, window);
			this.#store.appendAudit({
				agentId,
				hostname: agent.hostname,
				eventType: "exit_authorized",
				severity: "info",
				detailJson: JSON.stringify({
					phase: "offline_code_issued",
					mode: "offline_challenge",
					challenge,
					approvedBy,
					reason,
					window,
				}),
				occurredAt: now,
			});
			return { agentId, challenge, code, window, expiresAt };
		} finally {
			secret.fill(0);
		}
	}

	listAuthorizations(agentId: string, options: Page = {}): Authorization[] {
		return this.#store.listExitAuthorizations(agentId, options);
	}
}
