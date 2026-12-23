import { createHash, createHmac, randomBytes } from "node:crypto";
import type { AddressInfo } from "node:net";
import { describe, expect, it } from "vitest";
import { WebSocket, WebSocketServer } from "ws";
import { createAgentStore } from "../src/agent-store.js";
import { openDatabase } from "../src/db.js";
import { AgentGateway } from "../src/endpoint/agent-gateway.js";
import { createAgentJobStore } from "../src/endpoint/agent-job-store.js";
import { createInventoryStore } from "../src/inventory-store.js";

function waitFrame(socket: WebSocket, kind: string, reqId?: string): Promise<Record<string, unknown>> {
	return new Promise((resolve, reject) => {
		const timeout = setTimeout(() => {
			socket.off("message", onMessage);
			reject(new Error(`Timed out waiting for ${kind}`));
		}, 3000);
		const onMessage = (raw: Buffer) => {
			const frame = JSON.parse(raw.toString("utf8")) as Record<string, unknown>;
			if (frame.t !== kind || (reqId && frame.reqId !== reqId)) return;
			clearTimeout(timeout);
			socket.off("message", onMessage);
			resolve(frame);
		};
		socket.on("message", onMessage);
	});
}

describe("Agent outbox replay after a business-object FK cascade", () => {
	it("never ACKs an archive failure, then quarantines before accepted/duplicate receipts", async () => {
		const db = openDatabase(":memory:");
		const store = createAgentStore(db, randomBytes(32));
		const jobs = createAgentJobStore(db);
		const secret = randomBytes(32);
		const token = "tombstone-gateway-token";
		const agentId = "agent-orphan-replay";
		store.createToken({ id: "token-orphan", label: "QA", plainToken: token });
		store.createAgent({
			id: agentId,
			hostname: "qa-host",
			displayName: "qa-host",
			osType: "linux",
			osDistro: "QA",
			osArch: "amd64",
			agentVersion: "1.2",
			tokenId: "token-orphan",
			lastHeartbeatAt: 0,
			deviceSecret: secret,
		});
		createInventoryStore(db).createSystem({ id: "sys-orphan", code: "SYS-ORPHAN", name: "QA" });
		const job = jobs.enqueue({
			id: "req-orphan-archive",
			agentId,
			jobType: "readonly_probe",
			payload: { probeKey: "service_version", params: { service: "nginx" }, timeoutMs: 1000 },
			systemId: "sys-orphan",
		});
		db.prepare("DELETE FROM business_systems WHERE id = ?").run("sys-orphan");
		expect(jobs.get(job.id)).toBeUndefined();
		const errors: Error[] = [];
		const gateway = new AgentGateway({
			store,
			jobStore: jobs,
			replayDispatchDelayMs: 20,
			onError: (error) => errors.push(error),
		});
		const wss = new WebSocketServer({ host: "127.0.0.1", port: 0 });
		let socket: WebSocket | undefined;
		try {
			await new Promise<void>((resolve) => wss.once("listening", resolve));
			wss.on("connection", (peer, request) => {
				const auth = gateway.authorizeToken(request.headers.authorization?.replace(/^Bearer /, "") ?? "");
				if (auth) gateway.accept(peer, auth);
				else peer.close(1008, "Unauthorized");
			});
			const url = `ws://127.0.0.1:${(wss.address() as AddressInfo).port}`;
			socket = await new Promise<WebSocket>((resolve, reject) => {
				const peer = new WebSocket(url, { headers: { Authorization: `Bearer ${token}` } });
				peer.once("open", () => resolve(peer));
				peer.once("error", reject);
			});
			const bootId = "boot-orphan-replay";
			const ts = Date.now();
			const nonce = randomBytes(16).toString("hex");
			const sig = createHmac("sha256", secret)
				.update(`SENTINEL-HELLO-v1|${agentId}|${bootId}|${ts}|${nonce}`)
				.digest("hex");
			const welcome = waitFrame(socket, "welcome");
			socket.send(
				JSON.stringify({
					t: "hello",
					agentId,
					hostname: "qa-host",
					osType: "linux",
					osDistro: "QA",
					osArch: "amd64",
					ipAddrs: [],
					agentVersion: "1.2",
					guardEnabled: true,
					bootId,
					pendingAudits: [],
					authProof: { ts, nonce, sig },
				}),
			);
			await welcome;
			const payload = Buffer.from('{"original":"agent evidence"}');
			const digest = createHash("sha256").update(payload).digest("hex");
			const acks: Array<Record<string, unknown>> = [];
			socket.on("message", (raw: Buffer) => {
				const frame = JSON.parse(raw.toString("utf8")) as Record<string, unknown>;
				if (frame.t === "job_ack" && frame.reqId === job.id) acks.push(frame);
			});
			const replay = (sha256 = digest) => {
				socket?.send(JSON.stringify({ t: "data", reqId: job.id, seq: 0, b64: payload.toString("base64"), done: true }));
				socket?.send(JSON.stringify({ t: "result", reqId: job.id, ok: true, sha256, jobKind: "probe" }));
			};
			db.exec(`CREATE TRIGGER qa_fail_orphan_capture BEFORE UPDATE OF capture_state ON agent_job_tombstones
				BEGIN SELECT RAISE(ABORT, 'injected archive failure'); END`);
			replay();
			for (let i = 0; i < 50 && errors.length === 0; i++) await new Promise((resolve) => setTimeout(resolve, 10));
			expect(errors.some((error) => error.message.includes("injected archive failure"))).toBe(true);
			expect(acks).toEqual([]);
			expect(jobs.getTombstone(job.id)?.capture_state).toBe("awaiting_result");
			db.exec("DROP TRIGGER qa_fail_orphan_capture");
			const accepted = waitFrame(socket, "job_ack", job.id);
			replay();
			expect(await accepted).toMatchObject({ status: "accepted", sha256: digest });
			expect(jobs.getTombstone(job.id)).toMatchObject({ capture_state: "quarantined_success", result_sha256: digest });
			expect(store.getAgent(agentId)).toMatchObject({ online: true, protectionState: "protected" });
			expect(store.getAudit(`agent-job-quarantine:${job.id}`)).toMatchObject({
				eventType: "agent_job_result_quarantined",
				severity: "high",
			});
			expect(Buffer.from(jobs.getTombstoneEvidence(job.id)?.result_blob ?? [])).toEqual(payload);
			expect(jobs.get(job.id)).toBeUndefined();
			const duplicate = waitFrame(socket, "job_ack", job.id);
			replay();
			expect(await duplicate).toMatchObject({ status: "duplicate", sha256: digest });
			const rejected = waitFrame(socket, "job_ack", job.id);
			replay("f".repeat(64));
			expect(await rejected).toMatchObject({ status: "rejected" });
			expect(Buffer.from(jobs.getTombstoneEvidence(job.id)?.result_blob ?? [])).toEqual(payload);
		} finally {
			socket?.terminate();
			gateway.dispose();
			await new Promise<void>((resolve) => wss.close(() => resolve()));
			db.close();
		}
	});
});
