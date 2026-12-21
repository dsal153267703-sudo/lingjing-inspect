import { createHash, createHmac, randomBytes } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it, vi } from "vitest";
import { createAgentStore, type WalCursor } from "../src/agent-store.js";
import { openDatabase } from "../src/db.js";
import { AgentAuditService, type AuditGateway, type GuardEvent } from "../src/endpoint/audit-service.js";
import { AgentExitAuth } from "../src/endpoint/exit-auth.js";
import { isGuardConfirmedShutdown } from "../src/endpoint/shutdown-proof.js";

function bearer(secret: Buffer): string {
	return createHmac("sha256", secret).update("GUARD_HTTP_BEARER_V2").digest("hex");
}

function heartbeat(secret: Buffer, occurredAt: number, nonce: string, bootId = "boot-v2") {
	const agentId = "guard-v2-agent";
	return {
		agentId,
		bootId,
		nonce,
		occurredAt,
		signature: createHmac("sha256", secret)
			.update(`GUARD_HEARTBEAT_V2|${agentId}|${bootId}|${nonce}|${occurredAt}`)
			.digest("hex"),
	};
}

function signedEvent(
	secret: Buffer,
	eventId: string,
	sequence: number,
	previous: string,
	eventType: GuardEvent["eventType"] = "host_shutdown",
	detail: GuardEvent["detail"] = { bootId: "boot-v2", source: "guard" },
	occurredAt = Date.now(),
): GuardEvent {
	const agentId = "guard-v2-agent";
	const canonicalDetail = Object.fromEntries(
		Object.entries(detail).sort(([left], [right]) => (left < right ? -1 : left > right ? 1 : 0)),
	);
	const payload = JSON.stringify({
		seq: sequence,
		prev: previous,
		agentId,
		eventId,
		eventType,
		occurredAt,
		detail: canonicalDetail,
	});
	return {
		agentId,
		guardKeyVersion: 2,
		eventId,
		eventType,
		occurredAt,
		detail,
		walSequence: sequence,
		walPrevious: previous,
		signature: createHmac("sha256", secret).update("SENTINEL-AUDIT-v1\n").update(payload).digest("hex"),
	};
}

function fixture(databasePath = ":memory:") {
	const db = openDatabase(databasePath);
	const encryptionKey = randomBytes(32);
	const store = createAgentStore(db, encryptionKey);
	const token = "agent-credential-that-must-not-work-for-guard-v2";
	const registered = store.createToken({ label: "fixture", plainToken: token });
	const deviceSecret = randomBytes(32);
	const guardSecret = randomBytes(32);
	store.createAgent({
		id: "guard-v2-agent",
		hostname: "fixture",
		displayName: "fixture",
		osType: "linux",
		osDistro: "Kylin V10",
		osArch: "amd64",
		agentVersion: "1",
		tokenId: registered.id,
		deviceSecret,
		guardSecret,
		lastBootId: "boot-v2",
	});
	const sessionNonce = store.rotateGuardSessionNonce("guard-v2-agent");
	const acceptSignedGuardWalCursor = vi.fn(
		(_agentId: string, _tokenId: string, _previous: WalCursor, _next: WalCursor, _grant: boolean) => true,
	);
	const gateway: AuditGateway = {
		collectSbom: vi.fn(async () => ({ ok: true, data: Buffer.alloc(0) })),
		executeReadOnly: vi.fn(async () => ({ ok: true, data: Buffer.alloc(0) })),
		sendExitGrant: vi.fn(() => true),
		disconnectToken: vi.fn(),
		acceptSignedGuardWalCursor,
		revokeConfirmedExitWindow: vi.fn(),
	};
	const onAlert = vi.fn(async () => undefined);
	const service = new AgentAuditService(db, store, {
		gateway,
		exitAuth: new AgentExitAuth(store),
		downloadsDir: ".",
		onAlert,
	});
	return {
		db,
		store,
		token,
		deviceSecret,
		guardSecret,
		sessionNonce,
		encryptionKey,
		service,
		gateway,
		acceptSignedGuardWalCursor,
		onAlert,
	};
}

function signedFixtureEvent(
	f: ReturnType<typeof fixture>,
	eventId: string,
	sequence: number,
	previous: string,
	eventType: GuardEvent["eventType"] = "host_shutdown",
	detail: GuardEvent["detail"] = { bootId: "boot-v2", source: "guard" },
	occurredAt = Date.now(),
): GuardEvent {
	return signedEvent(
		f.guardSecret,
		eventId,
		sequence,
		previous,
		eventType,
		{
			...detail,
			guardSessionNonce: f.sessionNonce,
		},
		occurredAt,
	);
}

describe("Guard v2 independent identity", () => {
	it.each([
		{ currentBootId: "boot-after-guard-restart", name: "old boot and session" },
		{ currentBootId: "boot-v2", name: "old session on the same boot" },
	])("retains a delayed $name kill as critical evidence without offlining the new hello", async ({ currentBootId }) => {
		const f = fixture();
		try {
			const delayedKill = signedFixtureEvent(
				f,
				`delayed-kill-${currentBootId}`,
				1,
				"",
				"guard_detected_kill",
				{ source: "guard", bootId: "boot-v2", signalOrAction: "SIGKILL" },
				Date.now() - 1_000,
			);
			f.store.transaction(() => {
				f.store.updateAgent("guard-v2-agent", {
					lastBootId: currentBootId,
					lastHelloAt: Date.now(),
					online: true,
					stale: false,
					protectionState: "protected",
				});
				f.store.rotateGuardSessionNonce("guard-v2-agent");
			});
			expect(
				await f.service.reportGuardBatch(bearer(f.guardSecret), {
					agentId: delayedKill.agentId,
					events: [delayedKill],
				}),
			).toMatchObject({ acceptedEvents: 1, graceGranted: false });
			expect(f.store.getAudit(delayedKill.eventId)).toMatchObject({
				eventType: "guard_detected_kill",
				severity: "critical",
			});
			expect(f.onAlert).toHaveBeenCalledWith(expect.objectContaining({ id: delayedKill.eventId }));
			expect(f.store.getAgent("guard-v2-agent")).toMatchObject({
				lastBootId: currentBootId,
				online: true,
				stale: false,
				protectionState: "protected",
			});
		} finally {
			f.deviceSecret.fill(0);
			f.guardSecret.fill(0);
			f.db.close();
		}
	});

	it("marks only a current-session Guard kill offline while preserving its critical audit", async () => {
		const f = fixture();
		try {
			f.store.updateAgent("guard-v2-agent", { online: true, stale: false, protectionState: "protected" });
			const currentKill = signedFixtureEvent(f, "current-session-guard-kill", 1, "", "guard_detected_kill", {
				source: "guard",
				bootId: "boot-v2",
				signalOrAction: "SIGKILL",
			});
			expect(
				await f.service.reportGuardBatch(bearer(f.guardSecret), {
					agentId: currentKill.agentId,
					events: [currentKill],
				}),
			).toMatchObject({ acceptedEvents: 1 });
			expect(f.store.getAudit(currentKill.eventId)).toMatchObject({ severity: "critical" });
			expect(f.store.getAgent(currentKill.agentId)).toMatchObject({
				online: false,
				stale: true,
				protectionState: "abnormal_offline",
			});
		} finally {
			f.deviceSecret.fill(0);
			f.guardSecret.fill(0);
			f.db.close();
		}
	});

	it.each([
		{ skewMs: -10_000, grantsGrace: true },
		{ skewMs: 10_000, grantsGrace: true },
	])("handles Guard guest clock offset $skewMs without reopening old-event trust", async ({ skewMs, grantsGrace }) => {
		const f = fixture();
		try {
			const helloAt = Date.now();
			f.store.updateAgent("guard-v2-agent", { lastHelloAt: helloAt, lastHeartbeatAt: helloAt, online: true });
			const event = signedFixtureEvent(
				f,
				`clock-offset-${skewMs}`,
				1,
				"",
				"host_shutdown",
				{ bootId: "boot-v2", source: "guard" },
				helloAt + skewMs,
			);
			const outcome = await f.service.reportGuardBatch(bearer(f.guardSecret), {
				agentId: event.agentId,
				events: [event],
			});
			expect(outcome).toMatchObject({ acceptedEvents: 1, graceGranted: grantsGrace });
			expect(f.store.getAudit(event.eventId)?.eventType).toBe("host_shutdown");
			expect(f.store.getAgent(event.agentId)?.protectionState).toBe("protected");
		} finally {
			f.deviceSecret.fill(0);
			f.guardSecret.fill(0);
			f.db.close();
		}
	});

	it("rejects a delayed prior-session shutdown despite a positive guest clock offset", async () => {
		const f = fixture();
		try {
			const oldShutdown = signedFixtureEvent(
				f,
				"old-positive-offset-shutdown",
				1,
				"",
				"host_shutdown",
				{ bootId: "boot-v2", source: "guard" },
				Date.now() + 10_000,
			);
			f.store.transaction(() => {
				f.store.updateAgent("guard-v2-agent", {
					lastHelloAt: Date.now(),
					lastHeartbeatAt: Date.now(),
					online: true,
					protectionState: "protected",
				});
				f.store.rotateGuardSessionNonce("guard-v2-agent");
			});
			const result = await f.service.reportGuardBatch(bearer(f.guardSecret), {
				agentId: oldShutdown.agentId,
				events: [oldShutdown],
			});
			expect(result).toMatchObject({ acceptedEvents: 1, graceGranted: false });
			expect(f.store.getAudit(oldShutdown.eventId)).toMatchObject({ eventType: "host_shutdown", severity: "info" });
			expect(f.store.getAgent(oldShutdown.agentId)?.protectionState).toBe("protected");
		} finally {
			f.deviceSecret.fill(0);
			f.guardSecret.fill(0);
			f.db.close();
		}
	});

	it("accepts only separately signed Guard WAL; replay neither moves Agent cursor nor renews grace", async () => {
		const f = fixture();
		try {
			const event = signedFixtureEvent(f, "shutdown-v2", 1, "");
			await expect(f.service.reportGuardBatch(f.token, { agentId: event.agentId, events: [event] })).rejects.toThrow(
				/Guard credential/,
			);
			const result = await f.service.reportGuardBatch(bearer(f.guardSecret), {
				agentId: event.agentId,
				events: [event],
			});
			expect(result).toMatchObject({ acceptedEvents: 1, graceGranted: true, cursor: { sequence: 1 } });
			expect(f.store.getWalCursor(event.agentId)).toEqual({ sequence: 0, signature: "" });
			expect(f.store.getGuardWalCursor(event.agentId)).toEqual({ sequence: 1, signature: event.signature });
			const storedShutdown = f.store.getAudit(event.eventId);
			if (!storedShutdown) throw new Error("Expected stored Guard shutdown");
			expect(isGuardConfirmedShutdown(storedShutdown, "boot-v2")).toBe(true);
			expect(f.acceptSignedGuardWalCursor).toHaveBeenCalledTimes(1);
			expect(
				await f.service.reportGuardBatch(bearer(f.guardSecret), {
					agentId: event.agentId,
					events: [event],
				}),
			).toMatchObject({ acceptedEvents: 0, graceGranted: false });
			expect(f.acceptSignedGuardWalCursor).toHaveBeenCalledTimes(1);
			expect(f.onAlert).toHaveBeenCalledTimes(1);
		} finally {
			f.deviceSecret.fill(0);
			f.guardSecret.fill(0);
			f.db.close();
		}
	});

	it("rejects a captured heartbeat after service restart, wrong boot, stale time, and Agent credential", () => {
		const f = fixture();
		try {
			const valid = heartbeat(f.guardSecret, Date.now(), randomBytes(16).toString("hex"));
			expect(() => f.service.reportGuardHeartbeat(f.token, valid)).toThrow(/Guard credential/);
			expect(f.service.reportGuardHeartbeat(bearer(f.guardSecret), valid).lastGuardHeartbeatAt).toBeGreaterThan(0);
			const restartedService = new AgentAuditService(f.db, f.store, {
				gateway: f.gateway,
				exitAuth: new AgentExitAuth(f.store),
				downloadsDir: ".",
			});
			expect(() => restartedService.reportGuardHeartbeat(bearer(f.guardSecret), valid)).toThrow(/replayed/);
			expect(() =>
				restartedService.reportGuardHeartbeat(
					bearer(f.guardSecret),
					heartbeat(f.guardSecret, Date.now() + 1, randomBytes(16).toString("hex"), "wrong-boot"),
				),
			).toThrow(/wrong-boot/);
			expect(() =>
				restartedService.reportGuardHeartbeat(
					bearer(f.guardSecret),
					heartbeat(f.guardSecret, Date.now() - 61_000, randomBytes(16).toString("hex")),
				),
			).toThrow(/clock skew/);
			expect(() =>
				restartedService.reportGuardHeartbeat(bearer(f.guardSecret), {
					...heartbeat(f.deviceSecret, Date.now() + 1, randomBytes(16).toString("hex")),
				}),
			).toThrow(/signature/);
		} finally {
			f.deviceSecret.fill(0);
			f.guardSecret.fill(0);
			f.db.close();
		}
	});

	it("keeps protection until a Guard-v2 WAL confirms the exact issued online permit", async () => {
		const f = fixture();
		try {
			const exitAuth = new AgentExitAuth(f.store);
			const grant = exitAuth.approveOnline({
				agentId: "guard-v2-agent",
				approvedBy: "admin",
				reason: "approved maintenance",
			});
			const reply = exitAuth.verifyExit("guard-v2-agent", {
				t: "exit_verify",
				reqId: "verify-1",
				mode: "online",
				authId: grant.authorization.id,
				code: grant.code,
			});
			expect(reply.t).toBe("exit_approved");
			expect(f.store.getAgent("guard-v2-agent")?.protectionState).toBe("protected");
			if (reply.t !== "exit_approved") throw new Error("permit not issued");
			const issued = f.store.findIssuedExitPermit("guard-v2-agent", grant.authorization.id);
			expect(issued?.eventType).toBe("exit_permit_issued");
			const wrong = signedFixtureEvent(f, "wrong-exit-confirmation", 1, "", "exit_authorized", {
				source: "guard",
				bootId: "boot-v2",
				authId: grant.authorization.id,
				permitNonce: "wrong-nonce",
			});
			await f.service.reportGuardBatch(bearer(f.guardSecret), { agentId: wrong.agentId, events: [wrong] });
			expect(f.store.getAgent("guard-v2-agent")?.protectionState).toBe("protected");
			const correct = signedFixtureEvent(f, "correct-exit-confirmation", 2, wrong.signature, "exit_authorized", {
				source: "guard",
				bootId: "boot-v2",
				authId: grant.authorization.id,
				permitNonce: reply.exitPermit.nonce,
			});
			await f.service.reportGuardBatch(bearer(f.guardSecret), { agentId: correct.agentId, events: [correct] });
			expect(f.store.getAgent("guard-v2-agent")?.protectionState).toBe("exit_authorized");
		} finally {
			f.deviceSecret.fill(0);
			f.guardSecret.fill(0);
			f.db.close();
		}
	});

	it("revokes a confirmed exit window only for the matching current Guard permit and restores protection", async () => {
		const f = fixture();
		try {
			f.store.updateAgent("guard-v2-agent", { online: true, protectionState: "protected" });
			const exitAuth = new AgentExitAuth(f.store);
			const grant = exitAuth.approveOnline({
				agentId: "guard-v2-agent",
				approvedBy: "admin",
				reason: "test short exit window",
			});
			const reply = exitAuth.verifyExit("guard-v2-agent", {
				t: "exit_verify",
				reqId: "expiry-check",
				mode: "online",
				authId: grant.authorization.id,
				code: grant.code,
			});
			if (reply.t !== "exit_approved") throw new Error("Expected a signed permit");
			const confirmed = signedFixtureEvent(f, "exit-window-confirmed", 1, "", "exit_authorized", {
				source: "guard",
				bootId: "boot-v2",
				authId: grant.authorization.id,
				permitNonce: reply.exitPermit.nonce,
			});
			const guardSessionHash = createHash("sha256").update(f.sessionNonce).digest("hex");
			const expired = signedEvent(
				f.guardSecret,
				"exit-window-expired",
				2,
				confirmed.signature,
				"tamper_detected",
				{
					source: "guard",
					bootId: "boot-v2",
					signalOrAction: "permit_exit_deadline_exceeded",
					authId: grant.authorization.id,
					permitNonce: reply.exitPermit.nonce,
					guardSessionHash,
				},
				confirmed.occurredAt + 1,
			);
			await f.service.reportGuardBatch(bearer(f.guardSecret), {
				agentId: confirmed.agentId,
				events: [confirmed, expired],
			});
			expect(f.store.getAgent(confirmed.agentId)).toMatchObject({
				protectionState: "protected",
				online: true,
			});
			expect(f.store.getAudit(expired.eventId)).toMatchObject({ eventType: "tamper_detected", severity: "critical" });
			expect(JSON.parse(f.store.getAudit(expired.eventId)?.detailJson ?? "{}")).toMatchObject({
				managerExitWindowRevoked: true,
				guardSessionHash,
			});
			expect(f.gateway.revokeConfirmedExitWindow).toHaveBeenCalledTimes(1);
			expect(f.gateway.revokeConfirmedExitWindow).toHaveBeenCalledWith(confirmed.agentId, {
				bootId: "boot-v2",
				authId: grant.authorization.id,
				permitNonce: reply.exitPermit.nonce,
				guardSessionHash,
			});
			// The raw Guard generation remains only in the original private exit proof.
			expect(expired.detail).not.toHaveProperty("guardSessionNonce");
		} finally {
			f.deviceSecret.fill(0);
			f.guardSecret.fill(0);
			f.db.close();
		}
	});

	it.each(["wrong permit", "old session", "wrong boot"])(
		"retains an unmatched %s deadline only as critical evidence",
		async (variant) => {
			const f = fixture();
			const variantId = variant.replaceAll(" ", "-");
			try {
				f.store.updateAgent("guard-v2-agent", { online: true, protectionState: "protected" });
				const exitAuth = new AgentExitAuth(f.store);
				const grant = exitAuth.approveOnline({
					agentId: "guard-v2-agent",
					approvedBy: "admin",
					reason: "test mismatched expiry",
				});
				const reply = exitAuth.verifyExit("guard-v2-agent", {
					t: "exit_verify",
					reqId: "expiry-mismatch",
					mode: "online",
					authId: grant.authorization.id,
					code: grant.code,
				});
				if (reply.t !== "exit_approved") throw new Error("Expected a signed permit");
				const confirmed = signedFixtureEvent(f, `confirmed-${variantId}`, 1, "", "exit_authorized", {
					source: "guard",
					bootId: "boot-v2",
					authId: grant.authorization.id,
					permitNonce: reply.exitPermit.nonce,
				});
				await f.service.reportGuardBatch(bearer(f.guardSecret), { agentId: confirmed.agentId, events: [confirmed] });
				expect(f.store.getAgent(confirmed.agentId)?.protectionState).toBe("exit_authorized");
				vi.mocked(f.gateway.revokeConfirmedExitWindow).mockClear();
				if (variant === "old session") f.store.rotateGuardSessionNonce(confirmed.agentId);
				if (variant === "wrong boot") f.store.updateAgent(confirmed.agentId, { lastBootId: "boot-new" });
				const expired = signedEvent(
					f.guardSecret,
					`expired-${variantId}`,
					2,
					confirmed.signature,
					"tamper_detected",
					{
						source: "guard",
						bootId: "boot-v2",
						signalOrAction: "permit_exit_deadline_exceeded",
						authId: grant.authorization.id,
						permitNonce: variant === "wrong permit" ? randomBytes(16).toString("hex") : reply.exitPermit.nonce,
						guardSessionHash: createHash("sha256").update(f.sessionNonce).digest("hex"),
					},
					confirmed.occurredAt + 1,
				);
				await f.service.reportGuardBatch(bearer(f.guardSecret), { agentId: expired.agentId, events: [expired] });
				expect(f.store.getAudit(expired.eventId)).toMatchObject({ severity: "critical" });
				expect(f.store.getAgent(expired.agentId)?.protectionState).toBe("exit_authorized");
				expect(f.gateway.revokeConfirmedExitWindow).not.toHaveBeenCalled();
			} finally {
				f.deviceSecret.fill(0);
				f.guardSecret.fill(0);
				f.db.close();
			}
		},
	);

	it("requires an adjacent Guard confirmation after offline-code use and the administrator preaudit", async () => {
		const f = fixture();
		try {
			const challenge = "ABC123";
			new AgentExitAuth(f.store).calculateOffline({
				agentId: "guard-v2-agent",
				approvedBy: "admin",
				reason: "network down",
				challenge,
			});
			const authId = `offline-${challenge}`;
			const permitNonce = randomBytes(16).toString("hex");
			const report = signedFixtureEvent(f, "offline-use", 1, "", "offline_exit_reported", {
				source: "guard",
				bootId: "boot-v2",
				authId,
				permitNonce,
				challenge,
				window: Math.floor(Date.now() / 300_000),
			});
			await f.service.reportGuardBatch(bearer(f.guardSecret), { agentId: report.agentId, events: [report] });
			expect(f.store.getAgent("guard-v2-agent")?.protectionState).toBe("protected");
			const confirmed = signedFixtureEvent(f, "offline-confirmed", 2, report.signature, "exit_authorized", {
				source: "guard",
				bootId: "boot-v2",
				authId,
				permitNonce,
			});
			await f.service.reportGuardBatch(bearer(f.guardSecret), { agentId: confirmed.agentId, events: [confirmed] });
			expect(f.store.getAgent("guard-v2-agent")?.protectionState).toBe("exit_authorized");
		} finally {
			f.deviceSecret.fill(0);
			f.guardSecret.fill(0);
			f.db.close();
		}
	});

	it("archives a new-boot offline exit without a session nonce as historical proof, never current authorization", async () => {
		const f = fixture();
		try {
			const challenge = "G7H8J9";
			new AgentExitAuth(f.store).calculateOffline({
				agentId: "guard-v2-agent",
				approvedBy: "admin",
				reason: "isolated host restart",
				challenge,
			});
			const authId = `offline-${challenge}`;
			const permitNonce = randomBytes(16).toString("hex");
			const bootId = "offline-reboot-without-hello";
			const report = signedEvent(f.guardSecret, "offline-new-boot-use", 1, "", "offline_exit_reported", {
				source: "guard",
				bootId,
				authId,
				permitNonce,
				challenge,
				window: Math.floor(Date.now() / 300_000),
			});
			const confirmed = signedEvent(f.guardSecret, "offline-new-boot-exit", 2, report.signature, "exit_authorized", {
				source: "guard",
				bootId,
				authId,
				permitNonce,
			});
			expect(
				await f.service.reportGuardBatch(bearer(f.guardSecret), {
					agentId: report.agentId,
					events: [report, confirmed],
				}),
			).toMatchObject({ acceptedEvents: 2, graceGranted: false });
			expect(f.store.getAgent(report.agentId)?.protectionState).toBe("protected");
			expect(JSON.parse(f.store.getAudit(confirmed.eventId)?.detailJson ?? "{}")).toMatchObject({
				reportSource: "guard_http_v2",
				grantConfirmed: false,
			});
			const historical = f.store
				.listAudit(report.agentId)
				.filter((event) => event.eventType === "offline_exit_historical_verified");
			expect(historical).toHaveLength(1);
			expect(historical[0]).toMatchObject({ severity: "info" });
			expect(JSON.parse(historical[0]?.detailJson ?? "{}")).toMatchObject({
				guardEventId: confirmed.eventId,
				reportEventId: report.eventId,
				bootId,
				currentSessionAuthorized: false,
			});
			expect(f.store.listAudit(report.agentId).some((event) => event.eventType === "guard_exit_claim_rejected")).toBe(
				false,
			);
			expect(
				await f.service.reportGuardBatch(bearer(f.guardSecret), {
					agentId: report.agentId,
					events: [report, confirmed],
				}),
			).toMatchObject({ acceptedEvents: 0 });
			expect(
				f.store.listAudit(report.agentId).filter((event) => event.eventType === "offline_exit_historical_verified"),
			).toHaveLength(1);
		} finally {
			f.deviceSecret.fill(0);
			f.guardSecret.fill(0);
			f.db.close();
		}
	});

	it("does not turn a delayed old permit WAL into authorization after a new hello on the same boot", async () => {
		const f = fixture();
		try {
			const exitAuth = new AgentExitAuth(f.store);
			const grant = exitAuth.approveOnline({
				agentId: "guard-v2-agent",
				approvedBy: "admin",
				reason: "maintenance",
			});
			const reply = exitAuth.verifyExit("guard-v2-agent", {
				t: "exit_verify",
				reqId: "old-permit",
				mode: "online",
				authId: grant.authorization.id,
				code: grant.code,
			});
			if (reply.t !== "exit_approved") throw new Error("permit not issued");
			const oldGuardEvent = signedFixtureEvent(f, "late-old-permit", 1, "", "exit_authorized", {
				source: "guard",
				bootId: "boot-v2",
				authId: grant.authorization.id,
				permitNonce: reply.exitPermit.nonce,
			});
			f.store.transaction(() => {
				f.store.updateAgent("guard-v2-agent", {
					lastHelloAt: Date.now() + 1_000,
					lastHeartbeatAt: Date.now() + 1_001,
					online: true,
					protectionState: "protected",
				});
				f.store.rotateGuardSessionNonce("guard-v2-agent");
			});
			await f.service.reportGuardBatch(bearer(f.guardSecret), {
				agentId: oldGuardEvent.agentId,
				events: [oldGuardEvent],
			});
			expect(f.store.getAgent("guard-v2-agent")?.protectionState).toBe("protected");
			expect(JSON.parse(f.store.getAudit(oldGuardEvent.eventId)?.detailJson ?? "{}")).toMatchObject({
				reportSource: "guard_http_v2",
				grantConfirmed: false,
			});
			const rejected = f.store
				.listAudit("guard-v2-agent")
				.find((event) => event.eventType === "guard_exit_claim_rejected");
			expect(rejected).toMatchObject({ severity: "critical" });
			expect(f.onAlert).toHaveBeenCalledWith(expect.objectContaining({ eventType: "guard_exit_claim_rejected" }));
		} finally {
			f.deviceSecret.fill(0);
			f.guardSecret.fill(0);
			f.db.close();
		}
	});

	it("keeps a full Agent audit quota from suppressing an independently signed Guard kill", async () => {
		const f = fixture();
		try {
			f.db.prepare("UPDATE check_agents SET wal_ack_bytes=? WHERE id=?").run(256 * 1024 * 1024, "guard-v2-agent");
			const kill = signedFixtureEvent(f, "guard-kill-when-agent-full", 1, "", "guard_detected_kill", {
				source: "guard",
				signalOrAction: "SIGKILL",
				bootId: "boot-v2",
			});
			expect(
				await f.service.reportGuardBatch(bearer(f.guardSecret), {
					agentId: kill.agentId,
					events: [kill],
				}),
			).toMatchObject({ acceptedEvents: 1 });
			expect(f.store.getAudit(kill.eventId)).toMatchObject({ severity: "critical", eventType: "guard_detected_kill" });
			expect(f.store.getGuardWalCursor(kill.agentId)?.sequence).toBe(1);
			expect(f.onAlert).toHaveBeenCalledWith(expect.objectContaining({ id: kill.eventId }));
		} finally {
			f.deviceSecret.fill(0);
			f.guardSecret.fill(0);
			f.db.close();
		}
	});

	it("rolls back Guard evidence with failed state persistence and survives a real database reopen", async () => {
		const directory = mkdtempSync(join(tmpdir(), "sentinel-guard-v2-"));
		const f = fixture(join(directory, "sentinel.db"));
		let originalClosed = false;
		try {
			const authorization = new AgentExitAuth(f.store);
			const grant = authorization.approveOnline({
				agentId: "guard-v2-agent",
				approvedBy: "admin",
				reason: "verified maintenance",
			});
			const reply = authorization.verifyExit("guard-v2-agent", {
				t: "exit_verify",
				reqId: "durable-permit",
				mode: "online",
				authId: grant.authorization.id,
				code: grant.code,
			});
			if (reply.t !== "exit_approved") throw new Error("Expected issued permit");
			const event = signedFixtureEvent(f, "durable-exit", 1, "", "exit_authorized", {
				source: "guard",
				bootId: "boot-v2",
				authId: grant.authorization.id,
				permitNonce: reply.exitPermit.nonce,
			});
			f.db.exec(`CREATE TRIGGER deny_guard_exit_state BEFORE UPDATE ON check_agents
				WHEN NEW.protection_state='exit_authorized'
				BEGIN SELECT RAISE(ABORT,'fixture-state-write-failed'); END`);
			await expect(
				f.service.reportGuardBatch(bearer(f.guardSecret), {
					agentId: event.agentId,
					events: [event],
				}),
			).rejects.toThrow(/fixture-state-write-failed/);
			expect(f.store.getAudit(event.eventId)).toBeNull();
			expect(f.store.getGuardWalCursor(event.agentId)).toEqual({ sequence: 0, signature: "" });
			expect(f.store.getAgent(event.agentId)?.protectionState).toBe("protected");
			f.db.exec("DROP TRIGGER deny_guard_exit_state");
			expect(
				await f.service.reportGuardBatch(bearer(f.guardSecret), {
					agentId: event.agentId,
					events: [event],
				}),
			).toMatchObject({ acceptedEvents: 1, cursor: { sequence: 1, signature: event.signature } });
			f.db.close();
			originalClosed = true;
			const reopened = openDatabase(join(directory, "sentinel.db"));
			try {
				const store = createAgentStore(reopened, f.encryptionKey);
				const service = new AgentAuditService(reopened, store, {
					gateway: f.gateway,
					exitAuth: new AgentExitAuth(store),
					downloadsDir: ".",
				});
				expect(store.getAgent(event.agentId)?.protectionState).toBe("exit_authorized");
				expect(store.getGuardWalCursor(event.agentId)).toEqual({ sequence: 1, signature: event.signature });
				expect(store.getAudit(event.eventId)?.eventType).toBe("exit_authorized");
				expect(
					await service.reportGuardBatch(bearer(f.guardSecret), {
						agentId: event.agentId,
						events: [event],
					}),
				).toMatchObject({ acceptedEvents: 0, cursor: { sequence: 1 } });
			} finally {
				reopened.close();
			}
		} finally {
			if (!originalClosed) f.db.close();
			f.deviceSecret.fill(0);
			f.guardSecret.fill(0);
			f.encryptionKey.fill(0);
			rmSync(directory, { recursive: true, force: true });
		}
	});
});
