import { createHash, createHmac, randomBytes } from "node:crypto";
import type { AddressInfo } from "node:net";
import { describe, expect, it } from "vitest";
import { WebSocket, WebSocketServer } from "ws";
import { createAgentStore } from "../src/agent-store.js";
import { openDatabase } from "../src/db.js";
import { AgentGateway } from "../src/endpoint/agent-gateway.js";
import { createAgentJobStore } from "../src/endpoint/agent-job-store.js";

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

describe("Agent result acknowledgement requires durable business commit", () => {
	it("does not ACK a callback failure, then replays the same reqId and SHA only once after recovery", async () => {
		const db = openDatabase(":memory:");
		const store = createAgentStore(db, randomBytes(32));
		const jobs = createAgentJobStore(db);
		const secret = randomBytes(32);
		const token = "retry-token";
		const agentId = "agent-commit-retry";
		store.createToken({ id: "token-retry", label: "QA", plainToken: token });
		store.createAgent({
			id: agentId,
			hostname: "qa-host",
			displayName: "qa-host",
			osType: "linux",
			osDistro: "QA",
			osArch: "amd64",
			agentVersion: "1.2",
			tokenId: "token-retry",
			lastHeartbeatAt: 0,
			deviceSecret: secret,
		});
		const job = jobs.enqueue({
			id: "req-commit-retry",
			agentId,
			jobType: "readonly_probe",
			payload: { probeKey: "service_version", params: { service: "nginx" }, timeoutMs: 1000 },
		});
		let writes = 0;
		const gateway = new AgentGateway({
			store,
			jobStore: jobs,
			replayDispatchDelayMs: 20,
			onDurableJobResult: () => {
				writes++;
				if (writes === 1) throw new Error("injected business DB write failure");
			},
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
			const bootId = "boot-commit-retry";
			const ts = Date.now();
			const nonce = randomBytes(16).toString("hex");
			const sig = createHmac("sha256", secret)
				.update(`SENTINEL-HELLO-v1|${agentId}|${bootId}|${ts}|${nonce}`)
				.digest("hex");
			const welcome = waitFrame(socket, "welcome");
			const dispatch = waitFrame(socket, "readonly_probe", job.id);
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
			await dispatch;
			const payload = Buffer.from('{"observed":"fixture"}');
			const digest = createHash("sha256").update(payload).digest("hex");
			const acks: Array<Record<string, unknown>> = [];
			socket.on("message", (raw: Buffer) => {
				const frame = JSON.parse(raw.toString("utf8")) as Record<string, unknown>;
				if (frame.t === "job_ack" && frame.reqId === job.id) acks.push(frame);
			});
			const sendResult = () => {
				socket?.send(JSON.stringify({ t: "data", reqId: job.id, seq: 0, b64: payload.toString("base64"), done: true }));
				socket?.send(JSON.stringify({ t: "result", reqId: job.id, ok: true, sha256: digest, jobKind: "probe" }));
			};
			sendResult();
			for (let i = 0; i < 50 && writes < 1; i++) await new Promise((resolve) => setTimeout(resolve, 10));
			expect(writes).toBe(1);
			expect(jobs.get(job.id)).toMatchObject({ status: "queued", business_committed_at: 0 });
			expect(acks).toEqual([]);
			const accepted = waitFrame(socket, "job_ack", job.id);
			sendResult();
			expect(await accepted).toMatchObject({ status: "accepted", sha256: digest });
			expect(jobs.get(job.id)?.business_committed_at).toBeGreaterThan(0);
			expect(jobs.get(job.id)?.status).toBe("completed");
			expect(writes).toBe(2);
			const duplicate = waitFrame(socket, "job_ack", job.id);
			sendResult();
			expect(await duplicate).toMatchObject({ status: "duplicate", sha256: digest });
			expect(writes).toBe(2);
		} finally {
			socket?.terminate();
			gateway.dispose();
			await new Promise<void>((resolve) => wss.close(() => resolve()));
			db.close();
		}
	});
});
