import { createHmac, randomBytes } from "node:crypto";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { join, resolve, sep } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { createAgentStore } from "../src/agent-store.js";
import type { ServerConfig } from "../src/config.js";
import { openDatabase } from "../src/db.js";
import { AgentAuditService, type AuditGateway } from "../src/endpoint/audit-service.js";
import { AgentExitAuth } from "../src/endpoint/exit-auth.js";
import { createManagerServer } from "../src/server.js";

const testRoot = resolve("apps/server/test");
const created: string[] = [];
type GuardDetail = Record<string, string | number | boolean | null>;
function signedGuardEvent(
	secret: Buffer,
	agentId: string,
	eventId: string,
	occurredAt: number,
	detail: GuardDetail,
	walSequence = 1,
	walPrevious = "",
) {
	// Go's signedFields struct uses this property order; encoding/json sorts map keys and HTML-escapes punctuation.
	const canonicalDetail = Object.fromEntries(
		Object.entries(detail).sort(([left], [right]) => (left < right ? -1 : left > right ? 1 : 0)),
	);
	const payload = JSON.stringify({
		seq: walSequence,
		prev: walPrevious,
		agentId,
		eventId,
		eventType: "guard_detected_kill",
		occurredAt,
		detail: canonicalDetail,
	}).replace(/[<>&\u2028\u2029]/g, (character) => `\\u${character.charCodeAt(0).toString(16).padStart(4, "0")}`);
	const signature = createHmac("sha256", secret).update("SENTINEL-AUDIT-v1\n").update(payload).digest("hex");
	return {
		agentId,
		eventId,
		eventType: "guard_detected_kill" as const,
		occurredAt,
		detail,
		walSequence,
		walPrevious,
		signature,
	};
}
function testDir(): string {
	const dir = mkdtempSync(join(testRoot, ".audit-service-test-"));
	created.push(dir);
	return dir;
}
afterEach(() => {
	for (const dir of created.splice(0)) {
		if (!dir.startsWith(`${testRoot}${sep}`)) throw new Error("Test cleanup escaped workspace");
		rmSync(dir, { recursive: true, force: true });
	}
});

function fixture() {
	const db = openDatabase(":memory:");
	const store = createAgentStore(db, randomBytes(32));
	const rawToken = "fixture-agent-token-1234567890123456789012";
	const token = store.createToken({ id: "token-a", label: "fixture", plainToken: rawToken });
	const deviceSecret = randomBytes(32);
	store.createAgent({
		id: "agent-a",
		hostname: "host-a",
		displayName: "host-a",
		osType: "linux",
		osDistro: "Kylin V10",
		osArch: "amd64",
		agentVersion: "1.0.0",
		tokenId: token.id,
		deviceSecret,
	});
	const gateway: AuditGateway = {
		collectSbom: vi.fn(async () => ({ ok: true, data: Buffer.from("sbom") })),
		executeReadOnly: vi.fn(async () => ({ ok: true, data: Buffer.from("probe") })),
		sendExitGrant: vi.fn(() => true),
		disconnectToken: vi.fn(),
	};
	const onAlert = vi.fn(async () => undefined);
	const directory = testDir();
	const downloadsDir = join(directory, "downloads");
	mkdirSync(downloadsDir);
	const service = new AgentAuditService(db, store, {
		gateway,
		exitAuth: new AgentExitAuth(store),
		downloadsDir,
		onAlert,
	});
	return { db, store, rawToken, token, deviceSecret, gateway, onAlert, service, downloadsDir };
}

describe("guard audit service", () => {
	it("rejects a newly reported guard WAL event when its HMAC, predecessor or detail is altered", async () => {
		const { db, store, rawToken, deviceSecret, service } = fixture();
		try {
			const event = signedGuardEvent(deviceSecret, "agent-a", "guard-forgery", 1_700_000_000_002, {
				signal: "SIGKILL",
				exitCode: 137,
			});
			await expect(service.reportAbnormalExit(rawToken, { ...event, signature: "0".repeat(64) })).rejects.toThrow(
				"Invalid guard signature",
			);
			await expect(
				service.reportAbnormalExit(rawToken, { ...event, walPrevious: "1".repeat(64), walSequence: 2 }),
			).rejects.toThrow("Invalid guard signature");
			await expect(
				service.reportAbnormalExit(rawToken, { ...event, detail: { signal: "SIGTERM", exitCode: 0 } }),
			).rejects.toThrow("Invalid guard signature");
			expect(store.getAudit("guard-forgery")).toBeNull();
			expect((await service.reportAbnormalExit(rawToken, event))?.id).toBe("guard-forgery");
		} finally {
			db.close();
		}
	});

	it("keeps the durable audit when optional IM alert delivery fails", async () => {
		const { db, store, rawToken, deviceSecret, onAlert, service } = fixture();
		try {
			onAlert.mockRejectedValueOnce(new Error("IM unavailable"));
			const stored = await service.reportAbnormalExit(
				rawToken,
				signedGuardEvent(deviceSecret, "agent-a", "guard-im-down", 1_700_000_000_001, { signal: "SIGKILL" }),
			);
			expect(stored?.id).toBe("guard-im-down");
			expect(store.getAudit("guard-im-down")?.severity).toBe("critical");
		} finally {
			db.close();
		}
	});

	it("binds a guard event to its token and appends immutable critical audit once", async () => {
		const { db, store, rawToken, deviceSecret, onAlert, service } = fixture();
		try {
			const event = signedGuardEvent(deviceSecret, "agent-a", "guard-1", 1_700_000_000_000, {
				signal: "SIGKILL",
				exitCode: 137,
			});
			await expect(service.reportAbnormalExit("wrong-token", event)).rejects.toThrow("Invalid endpoint token");
			await expect(service.reportAbnormalExit(rawToken, { ...event, detail: { password: "secret" } })).rejects.toThrow(
				"Invalid guard event",
			);
			const stored = await service.reportAbnormalExit(rawToken, event);
			expect(stored).toMatchObject({
				id: "guard-1",
				agentId: "agent-a",
				eventType: "guard_detected_kill",
				severity: "critical",
			});
			expect(store.getAgent("agent-a")).toMatchObject({
				protectionState: "abnormal_offline",
				online: false,
				stale: true,
			});
			expect(onAlert).toHaveBeenCalledTimes(1);
			expect(await service.reportAbnormalExit(rawToken, event)).toBeNull();
			expect(onAlert).toHaveBeenCalledTimes(1);
			await expect(service.reportAbnormalExit(rawToken, { ...event, signature: "b".repeat(64) })).rejects.toThrow();
			await expect(
				service.reportAbnormalExit(
					rawToken,
					signedGuardEvent(deviceSecret, "agent-a", "guard-1", event.occurredAt, { signal: "SIGTERM", exitCode: 0 }),
				),
			).rejects.toThrow("Conflicting immutable audit event");
			await expect(service.reportAbnormalExit(rawToken, { ...event, walPrevious: "0".repeat(64) })).rejects.toThrow();
			await expect(service.reportAbnormalExit(rawToken, { ...event, walSequence: 2 })).rejects.toThrow();
			expect(() => db.exec("UPDATE agent_audit_events SET severity='info' WHERE id='guard-1'")).toThrow("append-only");
			expect(() => db.exec("DELETE FROM agent_audit_events WHERE id='guard-1'")).toThrow("append-only");
			expect(service.listAudits("agent-a")).toHaveLength(1);
		} finally {
			db.close();
		}
	});

	it("issues and revokes bearer tokens, dispatches only bounded read-only requests", async () => {
		const { db, store, service, gateway } = fixture();
		try {
			const issued = service.issueToken("additional token");
			expect(issued.token).toMatch(/^[A-Za-z0-9_-]{43}$/);
			expect(JSON.stringify(issued.tokenView)).not.toContain(issued.token);
			expect(store.authenticateToken(issued.token)?.id).toBe(issued.tokenView.id);
			expect(service.listTokens()).toHaveLength(2);
			expect(service.revokeToken(issued.tokenView.id)).toBe(true);
			expect(store.authenticateToken(issued.token)).toBeNull();
			expect(gateway.disconnectToken).toHaveBeenCalledWith(issued.tokenView.id);
			expect(await service.collectSbom("agent-a", ["os_pkg", "ports_procs"])).toMatchObject({ ok: true });
			expect(await service.executeReadonly("agent-a", "port_listen_check", { port: 8080 })).toMatchObject({ ok: true });
			expect(() => service.collectSbom("agent-a", ["os_pkg", "os_pkg"])).toThrow("Invalid SBOM request");
			expect(() => service.executeReadonly("agent-a", "config_grep", { password: "x" })).toThrow(
				"Invalid readonly probe",
			);
		} finally {
			db.close();
		}
	});

	it("streams NDJSON audits and only whitelisted regular platform archives", async () => {
		const { db, store, service, downloadsDir } = fixture();
		try {
			store.appendAudit({
				agentId: "agent-a",
				hostname: "host-a",
				eventType: "tamper_detected",
				severity: "critical",
				detailJson: "{}",
				occurredAt: 100,
			});
			store.appendAudit({
				agentId: "agent-a",
				hostname: "host-a",
				eventType: "exit_code_wrong",
				severity: "high",
				detailJson: "{}",
				occurredAt: 200,
			});
			const lines: string[] = [];
			for await (const chunk of service.exportAudits("agent-a")) lines.push(Buffer.from(chunk).toString());
			const parsed = lines
				.join("")
				.trim()
				.split("\n")
				.map((line) => JSON.parse(line) as { eventType: string });
			expect(parsed.map((row) => row.eventType)).toEqual(["exit_code_wrong", "tamper_detected"]);
			writeFileSync(join(downloadsDir, "linux-amd64.zip"), Buffer.from("PK-safe-fixture"));
			const download = service.getDownload("linux-amd64");
			expect(download.filename).toBe("linux-amd64.zip");
			const chunks: Buffer[] = [];
			for await (const chunk of download.stream) chunks.push(Buffer.from(chunk));
			expect(Buffer.concat(chunks).toString()).toBe("PK-safe-fixture");
			expect(() => service.getDownload("../../etc/passwd")).toThrow("Unsupported agent platform");
		} finally {
			db.close();
		}
	});
});

describe("manager HTTP route integration", () => {
	it("keeps admin routes behind gate/session while guard bearer ingress remains cookie-free", async () => {
		const dataDir = testDir();
		const config: ServerConfig = {
			port: 0,
			gatewayPort: null,
			host: "127.0.0.1",
			offline: true,
			tls: false,
			gateToken: "fixturegate123",
			check: false,
			dataDir,
			webuiDist: join(dataDir, "webui"),
			downloadsDir: join(dataDir, "downloads"),
		};
		const notify = vi.fn(async () => undefined);
		const manager = createManagerServer(config, { notify });
		try {
			const ports = await manager.listen();
			const base = `http://127.0.0.1:${ports.port}`;
			const hidden = await fetch(`${base}/api/agents`);
			expect(hidden.status).toBe(404);
			const entry = await fetch(`${base}/fixturegate123`, { redirect: "manual" });
			expect(entry.status).toBe(302);
			const gate = entry.headers.get("set-cookie")?.split(";")[0];
			expect(gate).toBeTruthy();
			const setup = await fetch(`${base}/api/auth/setup`, {
				method: "POST",
				headers: { Cookie: gate ?? "", "Content-Type": "application/json" },
				body: JSON.stringify({ username: "admin", password: "strong-password-123" }),
			});
			expect(setup.status).toBe(201);
			const session = setup.headers.get("set-cookie")?.split(";")[0];
			const cookies = `${gate}; ${session}`;
			expect((await fetch(`${base}/api/agents`, { headers: { Cookie: gate ?? "" } })).status).toBe(401);
			const enroll = await fetch(`${base}/api/agents/enroll`, {
				method: "POST",
				headers: { Cookie: cookies, "Content-Type": "application/json" },
				body: JSON.stringify({
					agentId: "agent-http",
					hostname: "host-http",
					osType: "linux",
					osDistro: "Kylin V10",
					osArch: "amd64",
					agentVersion: "1.0.0",
					label: "enrollment",
				}),
			});
			expect(enroll.status).toBe(201);
			const provision = (await enroll.json()) as { token: string; deviceSecret: string; agent: { id: string } };
			expect(Buffer.from(provision.deviceSecret, "base64")).toHaveLength(32);
			expect(provision.agent.id).toBe("agent-http");
			const list = await fetch(`${base}/api/agents`, { headers: { Cookie: cookies } });
			expect(list.status).toBe(200);
			expect(JSON.stringify(await list.json())).not.toContain(provision.deviceSecret);
			const event = signedGuardEvent(
				Buffer.from(provision.deviceSecret, "base64"),
				"agent-http",
				"http-kill-1",
				Date.now(),
				{ signal: "SIGKILL", exitCode: 137 },
			);
			const guard = await fetch(`${base}/api/agents/v1/abnormal-exit`, {
				method: "POST",
				headers: {
					Authorization: `Bearer ${provision.token}`,
					"Content-Type": "application/json",
				},
				body: JSON.stringify(event),
			});
			expect(guard.status).toBe(202);
			expect(notify).toHaveBeenCalledTimes(1);
			const audits = await fetch(`${base}/api/agents/audits?agentId=agent-http`, { headers: { Cookie: cookies } });
			expect(audits.status).toBe(200);
			expect(JSON.stringify(await audits.json())).toContain("guard_detected_kill");
			const withoutToken = await fetch(`${base}/api/agents/v1/abnormal-exit`, {
				method: "POST",
				headers: { "Content-Type": "application/json" },
				body: JSON.stringify(event),
			});
			expect(withoutToken.status).toBe(401);
			const invalidToken = await fetch(`${base}/api/agents/v1/abnormal-exit`, {
				method: "POST",
				headers: { Authorization: `Bearer ${"x".repeat(43)}`, "Content-Type": "application/json" },
				body: JSON.stringify(event),
			});
			expect(invalidToken.status).toBe(401);
			const malformed = await fetch(`${base}/api/agents/v1/abnormal-exit`, {
				method: "POST",
				headers: { Authorization: `Bearer ${provision.token}`, "Content-Type": "application/json" },
				body: JSON.stringify({ ...event, detail: { deviceSecret: "must-not-log" } }),
			});
			expect(malformed.status).toBe(400);
		} finally {
			await manager.close();
		}
	});
});
