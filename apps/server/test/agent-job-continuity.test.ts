import { createHash, createHmac, randomBytes } from "node:crypto";
import type { AddressInfo } from "node:net";
import { afterEach, describe, expect, it } from "vitest";
import { WebSocket, WebSocketServer } from "ws";
import { createAgentStore } from "../src/agent-store.js";
import { evaluateAgentProbeCompliance } from "../src/agents/probe-compiler.js";
import { openDatabase } from "../src/db.js";
import { AgentGateway } from "../src/endpoint/agent-gateway.js";
import { type AgentJob, createAgentJobStore } from "../src/endpoint/agent-job-store.js";
import { createInspectionStore } from "../src/inspection-store.js";
import { createInventoryStore } from "../src/inventory-store.js";

const helloBase = {
	t: "hello",
	agentId: "agent-cont-1",
	hostname: "prod-app-01",
	osType: "linux",
	osDistro: "Kylin Linux Advanced Server V10",
	osArch: "amd64",
	ipAddrs: ["10.20.1.50"],
	agentVersion: "1.2.0",
	guardEnabled: true,
	bootId: "boot-cont-1",
	pendingAudits: [],
} as const;

function signedHello(secret: Buffer) {
	const ts = Date.now();
	const nonce = randomBytes(16).toString("hex");
	const sig = createHmac("sha256", secret)
		.update(`SENTINEL-HELLO-v1|${helloBase.agentId}|${helloBase.bootId}|${ts}|${nonce}`)
		.digest("hex");
	return { ...helloBase, authProof: { ts, nonce, sig } };
}

function sha256Hex(payload: Buffer): string {
	return createHash("sha256").update(payload).digest("hex");
}

function connectWs(url: string, token: string): Promise<WebSocket> {
	return new Promise((resolve, reject) => {
		const ws = new WebSocket(url, { headers: { Authorization: `Bearer ${token}` } });
		ws.once("open", () => resolve(ws));
		ws.once("error", reject);
	});
}

function nextFrame(
	ws: WebSocket,
	predicate?: (f: Record<string, unknown>) => boolean,
	label = "frame",
): Promise<Record<string, unknown>> {
	return new Promise((resolve, reject) => {
		const observed: string[] = [];
		const timer = setTimeout(() => {
			ws.off("message", onMsg);
			reject(new Error(`Timed out waiting for WS ${label}; observed: ${observed.join(",") || "none"}`));
		}, 3_000);
		const onMsg = (raw: Buffer) => {
			const parsed = JSON.parse(raw.toString("utf8")) as Record<string, unknown>;
			observed.push(String(parsed.t ?? "unknown"));
			if (!predicate || predicate(parsed)) {
				clearTimeout(timer);
				ws.off("message", onMsg);
				resolve(parsed);
			}
		};
		ws.on("message", onMsg);
	});
}

const cleanups: Array<() => Promise<void>> = [];
afterEach(async () => {
	for (const fn of cleanups.splice(0)) await fn();
});

async function setupHarness(
	opts: {
		authorizeJobReplay?: (job: AgentJob) => boolean;
		onDurableJobResult?: (
			job: AgentJob,
			result: { ok: boolean; data?: Buffer; error?: string; sha256: string },
		) => Promise<void> | void;
	} = {},
) {
	const db = openDatabase(":memory:");
	const store = createAgentStore(db, randomBytes(32));
	const jobStore = createAgentJobStore(db);
	const token = "continuity-token-secret";
	const deviceSecret = randomBytes(32);
	store.createToken({ id: "tok-c1", label: "continuity", plainToken: token });
	store.createAgent({
		id: helloBase.agentId,
		hostname: helloBase.hostname,
		displayName: helloBase.hostname,
		osType: helloBase.osType,
		osDistro: helloBase.osDistro,
		osArch: helloBase.osArch,
		agentVersion: helloBase.agentVersion,
		tokenId: "tok-c1",
		lastHeartbeatAt: 0,
		deviceSecret,
	});
	// Durable jobs have real foreign keys: seed the referenced inventory and
	// inspection rows instead of weakening SQLite enforcement in this harness.
	const inventory = createInventoryStore(db);
	for (const systemId of ["sys-1", "sys-offline", "sys-revoked"]) {
		inventory.createSystem({ id: systemId, code: systemId, name: systemId, department: "QA" });
	}
	const inspection = createInspectionStore(db);
	const now = Date.now();
	for (const campaignId of ["camp-1", "camp-offline", "camp-revoked"]) {
		inspection.campaigns.create({
			id: campaignId,
			notice_id: null,
			title: campaignId,
			risk_type: "baseline",
			scope_summary: "QA fixture",
			deadline_at: now + 86_400_000,
			status: "dispatching",
			created_by: "admin",
			created_at: now,
			updated_at: now,
		});
	}
	inspection.checklistItems.create({
		id: "item-1",
		campaign_id: "camp-1",
		seq: 1,
		category: "version",
		title: "Spring Boot version",
		requirement: "Read installed version",
		fill_guide: "Capture read-only output",
		mapped_rule_id: null,
		probe_key: "service_version",
		probe_params_json: JSON.stringify({ service: "spring-boot" }),
		required_evidence: "command_output",
	});
	inspection.dispatches.create({
		id: "disp-1",
		campaign_id: "camp-1",
		system_id: "sys-1",
		owner_id: null,
		agent_id: helloBase.agentId,
		fill_token_hash: sha256Hex(Buffer.from("continuity-fill-token-fixture")),
		dispatch_channel: "agent_only",
		im_status: "skipped_offline",
		im_error: null,
		agent_job_status: "queued",
		fill_status: "pending",
		sent_at: now,
		submitted_at: null,
		deadline_at: now + 86_400_000,
	});
	const gateway = new AgentGateway({
		store,
		jobStore,
		replayDispatchDelayMs: 20,
		...(opts.authorizeJobReplay ? { authorizeJobReplay: opts.authorizeJobReplay } : {}),
		...(opts.onDurableJobResult ? { onDurableJobResult: opts.onDurableJobResult } : {}),
	});
	const wss = new WebSocketServer({ port: 0 });
	await new Promise<void>((resolve) => wss.once("listening", resolve));
	wss.on("connection", (ws, req) => {
		const bearer = req.headers.authorization?.replace(/^Bearer /, "") ?? "";
		const auth = gateway.authorizeToken(bearer);
		if (auth) gateway.accept(ws, auth);
		else ws.close(1008, "Unauthorized");
	});
	const port = (wss.address() as AddressInfo).port;
	const url = `ws://127.0.0.1:${port}`;
	cleanups.push(async () => {
		gateway.dispose();
		await new Promise<void>((resolve) => wss.close(() => resolve()));
		db.close();
	});
	return { db, store, jobStore, gateway, token, deviceSecret, url };
}

describe("zero-error disconnected Agent task continuation (agent_jobs + SHA-256 + job_ack + RBAC)", () => {
	it("does not ACK a manual result if its durable output was not saved", async () => {
		const h = await setupHarness({ authorizeJobReplay: () => true, onDurableJobResult: () => undefined });
		const ws = await connectWs(h.url, h.token);
		const welcome = nextFrame(ws, (frame) => frame.t === "welcome");
		ws.send(JSON.stringify(signedHello(h.deviceSecret)));
		await welcome;
		const outbound = nextFrame(ws, (frame) => frame.t === "readonly_probe");
		const reqId = "req-manual-no-output";
		const request = h.gateway.executeReadOnly(helloBase.agentId, "service_version", { service: "nginx" }, 5_000, {
			durable: true,
			manualRequest: true,
			reqId,
			requestedBy: "admin",
		});
		await outbound;
		const bytes = Buffer.from("read-only result");
		const acks: unknown[] = [];
		ws.on("message", (raw: Buffer) => {
			const frame = JSON.parse(raw.toString("utf8")) as Record<string, unknown>;
			if (frame.t === "job_ack" && frame.reqId === reqId) acks.push(frame);
		});
		ws.send(JSON.stringify({ t: "data", reqId, seq: 0, b64: bytes.toString("base64"), done: true }));
		ws.send(JSON.stringify({ t: "result", reqId, ok: true, sha256: sha256Hex(bytes), jobKind: "probe" }));
		expect(await request).toMatchObject({ ok: false });
		expect(acks).toEqual([]);
		expect(h.jobStore.getManualOutput(reqId)).toBeUndefined();
		expect(h.jobStore.get(reqId)).toMatchObject({ status: "queued", business_committed_at: 0 });
		ws.terminate();
	});
	it("retains a manual Agent result after disconnect and accepts its exact exhausted-reqId replay", async () => {
		let durableJobs: ReturnType<typeof createAgentJobStore> | undefined;
		const h = await setupHarness({
			authorizeJobReplay: () => true,
			onDurableJobResult: (job, result) => {
				if (!durableJobs) throw new Error("Missing manual output store");
				if (result.ok && result.data)
					durableJobs.captureManualOutput({ job, result: { ok: true, data: result.data, sha256: result.sha256 } });
				else durableJobs.captureManualOutput({ job, result: { ok: false, error: result.error ?? "Agent failed" } });
			},
		});
		durableJobs = h.jobStore;
		const first = await connectWs(h.url, h.token);
		const firstWelcome = nextFrame(first, (frame) => frame.t === "welcome");
		first.send(JSON.stringify(signedHello(h.deviceSecret)));
		await firstWelcome;
		const outboundPromise = nextFrame(first, (frame) => frame.t === "readonly_probe");
		const reqId = "req-manual-replay";
		const originalRequest = h.gateway.executeReadOnly(
			helloBase.agentId,
			"service_version",
			{ service: "nginx" },
			5_000,
			{ durable: true, manualRequest: true, reqId, requestedBy: "admin" },
		);
		expect(await outboundPromise).toMatchObject({ reqId });
		h.db.prepare("UPDATE agent_jobs SET max_attempts=1 WHERE id=?").run(reqId);
		first.terminate();
		expect(await originalRequest).toMatchObject({ ok: false });
		expect(h.jobStore.get(reqId)).toMatchObject({ status: "failed", failure_kind: "retry_exhausted" });
		const second = await connectWs(h.url, h.token);
		const secondWelcome = nextFrame(second, (frame) => frame.t === "welcome");
		second.send(JSON.stringify(signedHello(h.deviceSecret)));
		await secondWelcome;
		const data = Buffer.from('{"nginx":"1.2.3","source":"read-only fixture"}');
		const sha256 = sha256Hex(data);
		const receipt = nextFrame(second, (frame) => frame.t === "job_ack" && frame.reqId === reqId);
		second.send(JSON.stringify({ t: "data", reqId, seq: 0, b64: data.toString("base64"), done: true }));
		second.send(JSON.stringify({ t: "result", reqId, ok: true, sha256, jobKind: "probe" }));
		expect(await receipt).toMatchObject({ status: "accepted", sha256 });
		expect(h.jobStore.get(reqId)).toMatchObject({ status: "completed", business_committed_at: expect.any(Number) });
		expect(h.jobStore.getManualOutput(reqId)).toMatchObject({ result_sha256: sha256, result_bytes: data.length });
		expect(Buffer.from(h.jobStore.getManualEvidence(reqId)?.result_blob ?? [])).toEqual(data);
		second.terminate();
	});
	it("quarantines a result if its business system is deleted during the async callback", async () => {
		let dbForCallback: ReturnType<typeof openDatabase> | undefined;
		const h = await setupHarness({
			authorizeJobReplay: () => true,
			onDurableJobResult: async () => {
				await new Promise((resolve) => setTimeout(resolve, 5));
				dbForCallback?.prepare("DELETE FROM business_systems WHERE id=?").run("sys-1");
			},
		});
		dbForCallback = h.db;
		const ws = await connectWs(h.url, h.token);
		const welcome = nextFrame(ws, (frame) => frame.t === "welcome");
		ws.send(JSON.stringify(signedHello(h.deviceSecret)));
		await welcome;
		const dispatched = nextFrame(ws, (frame) => frame.t === "readonly_probe");
		const request = h.gateway.executeReadOnly(helloBase.agentId, "service_version", { service: "spring-boot" }, 5_000, {
			durable: true,
			campaignId: "camp-1",
			systemId: "sys-1",
			dispatchId: "disp-1",
			checklistItemId: "item-1",
			requestedBy: "admin",
		});
		const outbound = await dispatched;
		const reqId = String(outbound.reqId);
		const bytes = Buffer.from("original evidence preserved despite deletion");
		const sha256 = sha256Hex(bytes);
		const receipt = nextFrame(ws, (frame) => frame.t === "job_ack" && frame.reqId === reqId);
		ws.send(JSON.stringify({ t: "data", reqId, seq: 0, b64: bytes.toString("base64"), done: true }));
		ws.send(JSON.stringify({ t: "result", reqId, ok: true, sha256, jobKind: "probe" }));
		expect(await receipt).toMatchObject({ status: "accepted", sha256 });
		expect(await request).toMatchObject({ ok: false });
		expect(h.jobStore.get(reqId)).toBeUndefined();
		expect(h.jobStore.getTombstone(reqId)).toMatchObject({
			capture_state: "quarantined_success",
			result_sha256: sha256,
		});
		expect(Buffer.from(h.jobStore.getTombstoneEvidence(reqId)?.result_blob ?? [])).toEqual(bytes);
		expect(h.store.getAudit(`agent-job-quarantine:${reqId}`)).toMatchObject({
			severity: "high",
			eventType: "agent_job_result_quarantined",
		});
		ws.terminate();
	});
	it("serializes a reqId across replacement sockets while its business commit is pending", async () => {
		let releaseCommit: (() => void) | undefined;
		const heldCommit = new Promise<void>((resolve) => {
			releaseCommit = resolve;
		});
		let enteredCommit: (() => void) | undefined;
		const callbackEntered = new Promise<void>((resolve) => {
			enteredCommit = resolve;
		});
		let calls = 0;
		const h = await setupHarness({
			authorizeJobReplay: () => true,
			onDurableJobResult: async () => {
				calls++;
				enteredCommit?.();
				await heldCommit;
			},
		});
		const first = await connectWs(h.url, h.token);
		const firstWelcome = nextFrame(first, (frame) => frame.t === "welcome");
		first.send(JSON.stringify(signedHello(h.deviceSecret)));
		await firstWelcome;
		const dispatched = nextFrame(first, (frame) => frame.t === "readonly_probe");
		const request = h.gateway.executeReadOnly(helloBase.agentId, "service_version", { service: "spring-boot" }, 5_000, {
			durable: true,
			campaignId: "camp-1",
			systemId: "sys-1",
			dispatchId: "disp-1",
			checklistItemId: "item-1",
			requestedBy: "admin",
		});
		const outbound = await dispatched;
		const reqId = String(outbound.reqId);
		const bytes = Buffer.from("spring-boot version evidence");
		const sha256 = sha256Hex(bytes);
		const replay = (socket: WebSocket) => {
			socket.send(JSON.stringify({ t: "data", reqId, seq: 0, b64: bytes.toString("base64"), done: true }));
			socket.send(JSON.stringify({ t: "result", reqId, ok: true, sha256, jobKind: "probe" }));
		};
		replay(first);
		await callbackEntered;
		const second = await connectWs(h.url, h.token);
		const secondWelcome = nextFrame(second, (frame) => frame.t === "welcome");
		second.send(JSON.stringify(signedHello(h.deviceSecret)));
		await secondWelcome;
		const prematureAcks: unknown[] = [];
		second.on("message", (raw: Buffer) => {
			const frame = JSON.parse(raw.toString("utf8")) as Record<string, unknown>;
			if (frame.t === "job_ack" && frame.reqId === reqId) prematureAcks.push(frame);
		});
		replay(second);
		await new Promise((resolve) => setTimeout(resolve, 80));
		expect(calls).toBe(1);
		expect(prematureAcks).toEqual([]);
		releaseCommit?.();
		expect(await request).toMatchObject({ ok: true });
		expect(h.jobStore.get(reqId)).toMatchObject({ status: "completed", result_sha256: sha256 });
		const duplicate = nextFrame(second, (frame) => frame.t === "job_ack" && frame.reqId === reqId);
		replay(second);
		expect(await duplicate).toMatchObject({ status: "duplicate", sha256 });
		expect(calls).toBe(1);
		first.terminate();
		second.terminate();
	});
	it("delivers exact SHA-256 verified result after mid-job disconnect, deduplicates replays, and rejects tampered payloads", async () => {
		const committed: Array<{ jobId: string; sha256: string; text: string }> = [];
		const h = await setupHarness({
			authorizeJobReplay: () => true,
			onDurableJobResult: (job, res) => {
				committed.push({ jobId: job.id, sha256: res.sha256, text: res.data?.toString("utf8") ?? "" });
			},
		});

		// 1. Connect Agent and dispatch a live probe
		const ws1 = await connectWs(h.url, h.token);
		const welcome1P = nextFrame(ws1, (f) => f.t === "welcome");
		ws1.send(JSON.stringify(signedHello(h.deviceSecret)));
		await welcome1P;

		const probeFrameP = nextFrame(ws1, (f) => f.t === "readonly_probe");
		const livePromise = h.gateway.executeReadOnly(
			helloBase.agentId,
			"service_version",
			{ service: "spring-boot" },
			5_000,
			{
				durable: true,
				campaignId: "camp-1",
				systemId: "sys-1",
				dispatchId: "disp-1",
				checklistItemId: "item-1",
				requestedBy: "admin",
			},
		);
		const probeFrame = await probeFrameP;
		const reqId = String(probeFrame.reqId);
		expect(reqId).toBeTruthy();

		// 2. Simulate abrupt network disconnect BEFORE Agent can return the result
		ws1.terminate();
		const disconnectedResult = await livePromise;
		expect(disconnectedResult.ok).toBe(false);
		expect(h.jobStore.get(reqId)?.status).toBe("queued");

		// 3. Agent reconnects and replays the completed result from its local outbox
		const ws2 = await connectWs(h.url, h.token);
		const welcome2P = nextFrame(ws2, (f) => f.t === "welcome");
		ws2.send(JSON.stringify(signedHello(h.deviceSecret)));
		await welcome2P;

		const payloadBytes = Buffer.from(
			JSON.stringify({
				probe: "software_inventory_search",
				zeroDowntime: true,
				keywords: ["spring-boot"],
				matches: [
					{
						Ecosystem: "maven",
						Name: "spring-boot",
						Version: "2.7.10",
						InstallPath: "/opt/pay/pay-app.jar",
						RuntimeStatus: "running_live",
						PID: 4321,
						ProcessName: "java",
					},
				],
			}),
			"utf8",
		);
		const digest = sha256Hex(payloadBytes);

		// 3a. First send a TAMPERED digest -> Manager MUST reject with status="rejected" and zero commit!
		const badAckP = nextFrame(ws2, (f) => f.t === "job_ack" && f.reqId === reqId);
		const closed2P = new Promise<void>((resolve) => ws2.once("close", () => resolve()));
		ws2.send(JSON.stringify({ t: "data", reqId, seq: 0, b64: payloadBytes.toString("base64"), done: true }));
		ws2.send(JSON.stringify({ t: "result", reqId, ok: true, sha256: "0".repeat(64), jobKind: "probe" }));
		const badAck = await badAckP;
		expect(badAck.status).toBe("rejected");
		expect(committed).toHaveLength(0);
		// A digest mismatch is a protocol violation: the Manager closes that socket.
		// A fresh authenticated connection may safely retry the same durable reqId.
		await closed2P;
		const ws3 = await connectWs(h.url, h.token);
		const welcome3P = nextFrame(ws3, (f) => f.t === "welcome", "retry welcome");
		ws3.send(JSON.stringify(signedHello(h.deviceSecret)));
		await welcome3P;

		// 3b. Now send the authentic payload + matching SHA-256 -> Manager accepts and commits ONCE!
		const goodAckP = nextFrame(ws3, (f) => f.t === "job_ack" && f.reqId === reqId, "authentic job ACK");
		ws3.send(JSON.stringify({ t: "data", reqId, seq: 0, b64: payloadBytes.toString("base64"), done: true }));
		ws3.send(JSON.stringify({ t: "result", reqId, ok: true, sha256: digest, jobKind: "probe" }));
		const goodAck = await goodAckP;
		expect(goodAck.status).toBe("accepted");
		expect(goodAck.sha256).toBe(digest);
		expect(committed).toHaveLength(1);
		expect(committed[0]?.sha256).toBe(digest);
		expect(h.jobStore.get(reqId)?.status).toBe("completed");

		// 3c. Replay exact same result again (as if job_ack had been lost) -> idempotent status="duplicate", zero double-commit!
		const dupAckP = nextFrame(ws3, (f) => f.t === "job_ack" && f.reqId === reqId, "duplicate job ACK");
		ws3.send(JSON.stringify({ t: "data", reqId, seq: 0, b64: payloadBytes.toString("base64"), done: true }));
		ws3.send(JSON.stringify({ t: "result", reqId, ok: true, sha256: digest, jobKind: "probe" }));
		const dupAck = await dupAckP;
		expect(dupAck.status).toBe("duplicate");
		expect(committed).toHaveLength(1);

		ws3.close();
	});

	it("auto-dispatches offline-queued jobs sequentially upon reconnect and enforces RBAC revocation", async () => {
		let allowReplay = true;
		const committed: string[] = [];
		const h = await setupHarness({
			authorizeJobReplay: () => allowReplay,
			onDurableJobResult: (job) => {
				committed.push(job.id);
			},
		});

		// Queue a job while the Agent is offline
		const queuedJob = h.gateway.enqueueOfflineJob(
			helloBase.agentId,
			{ jobType: "readonly_probe", probeKey: "service_version", params: { service: "django" }, timeoutMs: 5_000 },
			{ campaignId: "camp-offline", systemId: "sys-offline", requestedBy: "operator-a" },
		);
		expect(queuedJob?.status).toBe("queued");
		if (!queuedJob) throw new Error("expected queuedJob");

		// Connect Agent -> Manager automatically dispatches queued job after welcome
		const ws = await connectWs(h.url, h.token);
		const welcomeP = nextFrame(ws, (f) => f.t === "welcome", "welcome");
		const dispatchP = nextFrame(ws, (f) => f.t === "readonly_probe" && f.reqId === queuedJob.id, "queued probe");
		ws.send(JSON.stringify(signedHello(h.deviceSecret)));
		await welcomeP;
		const dispatched = await dispatchP;
		expect(dispatched.probeKey).toBe("service_version");

		const body = Buffer.from(
			JSON.stringify({ probe: "software_inventory_search", zeroDowntime: true, keywords: ["django"], matches: [] }),
			"utf8",
		);
		const digest = sha256Hex(body);
		const ackP = nextFrame(ws, (f) => f.t === "job_ack" && f.reqId === queuedJob.id);
		ws.send(JSON.stringify({ t: "data", reqId: queuedJob.id, seq: 0, b64: body.toString("base64"), done: true }));
		ws.send(JSON.stringify({ t: "result", reqId: queuedJob.id, ok: true, sha256: digest, jobKind: "probe" }));
		const ack = await ackP;
		expect(ack.status).toBe("accepted");
		expect(committed).toEqual([queuedJob.id]);
		ws.close();

		// Wait briefly for close to settle on server before queuing next offline job
		await new Promise((r) => setTimeout(r, 40));

		// Queue another offline job, then revoke operator's RBAC permission BEFORE reconnect -> MUST become cancelled_revoked!
		const revokedJob = h.gateway.enqueueOfflineJob(
			helloBase.agentId,
			{ jobType: "readonly_probe", probeKey: "service_version", params: { service: "thinkphp" }, timeoutMs: 5_000 },
			{ campaignId: "camp-revoked", systemId: "sys-revoked", requestedBy: "revoked-user" },
		);
		if (!revokedJob) throw new Error("expected revokedJob");
		allowReplay = false;
		const wsRev = await connectWs(h.url, h.token);
		const welcomeRevP = nextFrame(wsRev, (f) => f.t === "welcome");
		wsRev.send(JSON.stringify(signedHello(h.deviceSecret)));
		await welcomeRevP;
		await new Promise((r) => setTimeout(r, 80));
		expect(h.jobStore.get(revokedJob.id)?.status).toBe("cancelled_revoked");
		expect(committed).toHaveLength(1);
		wsRev.close();
	});

	it("reports a process-associated framework version without pretending it is a loaded JVM version", () => {
		const raw = JSON.stringify({
			probe: "software_inventory_search",
			zeroDowntime: true,
			inspectionMode: "live_readonly_process_introspection",
			runtimeFrameworkCoverage: "partial",
			collectionComplete: true,
			matchesTruncated: false,
			keywords: ["spring-boot"],
			liveRunningCount: 1,
			matchedCount: 1,
			matches: [
				{
					Ecosystem: "maven",
					Name: "spring-boot",
					Version: "2.7.10",
					InstallPath: "/srv/billing/billing-service.jar",
					RuntimeStatus: "running_artifact",
					PID: 9876,
					ProcessName: "java",
					EvidenceSource: "live_proc_maps_jar",
				},
			],
		});
		const evaluated = evaluateAgentProbeCompliance({
			probeKey: "service_version",
			params: { service: "spring-boot" },
			rawOutput: raw,
			affectedProducts: [{ name: "spring-boot", versionConstraint: "<2.7.18", keywords: ["spring-boot"] }],
		});
		expect(evaluated.verdict).toBe("na");
		expect(evaluated.summary).toContain("关联构件文件");
		expect(evaluated.summary).toContain("不能在不停服且无运行时证明");
		expect(evaluated.summary).toContain("PID 9876/java");
		expect(evaluated.matchedComponents[0]?.version).toBe("2.7.10");
	});
});
