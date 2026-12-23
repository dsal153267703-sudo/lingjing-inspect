import { afterEach, describe, expect, it, vi } from "vitest";
import {
	DEVICE_MAX_FRAME_BYTES,
	DEVICE_MAX_STREAM_BYTES,
	decodeAgentDownFrame,
	decodeAgentUpFrame,
	encodeAgentFrame,
	encodeFrame,
	isAgentDownFrame,
	isAgentUpFrame,
	PendingRequests,
	StreamAssembler,
} from "../src/endpoint/agent-protocol.ts";

const signature = "a".repeat(64);
const permit = {
	agentId: "agent-1",
	authId: "auth-1",
	expiresAt: 1_700_000_000_000,
	nonce: "nonce-1",
	signature,
};
const hello = {
	t: "hello",
	agentId: "agent-1",
	hostname: "host-1",
	osType: "linux",
	osDistro: "KylinOS V10",
	osArch: "amd64",
	ipAddrs: ["10.0.0.1", "fe80::1"],
	agentVersion: "1.0.0",
	guardEnabled: true,
	bootId: "boot-1",
	pendingAudits: [
		{
			eventId: "evt-1",
			eventType: "guard_detected_kill",
			occurredAt: 1_700_000_000_000,
			detail: { signal: "SIGKILL", code: 9 },
			signature,
		},
	],
};

describe("agent WebSocket frames", () => {
	it("accepts all nine uplink shapes and rejects old or extra fields", () => {
		const uplink: unknown[] = [
			hello,
			{ t: "hb", guardAlive: true, cpuPct: 4.5, memMb: 128, ts: 1 },
			{ t: "sbom_report", reqId: "req-1", totalBytes: 1024 },
			{ t: "data", reqId: "req-1", seq: 0, b64: "YQ==", done: true },
			{ t: "result", reqId: "req-1", ok: false, error: "read-only probe failed" },
			{ t: "exit_verify", reqId: "req-2", authId: "auth-1", mode: "online", code: "01234567" },
			{ t: "exit_verify", reqId: "req-3", mode: "offline_challenge", code: "01234567", challenge: "ABC123" },
			{
				t: "abnormal_exit_attempt",
				eventId: "evt-2",
				signalOrAction: "SIGTERM",
				actorUser: "root",
				occurredAt: 1,
				detail: {},
			},
			{
				t: "guard_alert",
				eventId: "evt-3",
				signalOrAction: "SIGKILL",
				actorUser: "root",
				occurredAt: 1,
				detail: { exitCode: 137 },
			},
		];
		for (const frame of uplink) {
			expect(isAgentUpFrame(frame)).toBe(true);
			const encoded = encodeAgentFrame(frame);
			expect(encoded.ok).toBe(true);
			if (encoded.ok) expect(decodeAgentUpFrame(encoded.text)).toEqual(frame);
		}
		expect(isAgentUpFrame({ ...hello, droidId: "legacy" })).toBe(false);
		expect(isAgentUpFrame({ ...hello, ipAddrs: ["not-an-ip"] })).toBe(false);
		expect(isAgentUpFrame({ t: "data", reqId: "r", seq: 0, b64: "YQ=", done: true })).toBe(false);
		expect(
			isAgentUpFrame({ t: "exit_verify", reqId: "r", mode: "online", code: "12345678", challenge: "ABC123" }),
		).toBe(false);
		expect(isAgentUpFrame({ t: "exit_verify", reqId: "r", mode: "offline_challenge", code: "12345678" })).toBe(false);
		expect(isAgentUpFrame({ t: "sbom_report", reqId: "r", totalBytes: DEVICE_MAX_STREAM_BYTES + 1 })).toBe(false);
	});

	it("accepts six downlink shapes and only read-only probe keys", () => {
		const downlink: unknown[] = [
			{
				t: "welcome",
				agentId: "agent-1",
				serverTime: 1,
				offlineExitEnabled: true,
			},
			{ t: "sbom_collect", reqId: "req-1", scopes: ["os_pkg", "ports_procs"] },
			{
				t: "readonly_probe",
				reqId: "req-2",
				probeKey: "service_version",
				params: { service: "sshd" },
				timeoutMs: 5000,
			},
			{ t: "exit_grant_notice", authId: "auth-1", expiresAt: 1_700_000_000_000 },
			{ t: "exit_approved", reqId: "req-3", exitPermit: permit },
			{ t: "exit_denied", reqId: "req-4", reason: "locked", lockedUntil: 1_700_000_000_000 },
		];
		expect(isAgentDownFrame({ ...downlink[0], deviceSecret: Buffer.alloc(32).toString("base64") })).toBe(false);
		for (const frame of downlink) {
			expect(isAgentDownFrame(frame)).toBe(true);
			const encoded = encodeAgentFrame(frame);
			expect(encoded.ok).toBe(true);
			if (encoded.ok) expect(decodeAgentDownFrame(encoded.text)).toEqual(frame);
		}
		expect(isAgentDownFrame({ t: "check_exec", reqId: "req-2", checkType: "readonly_cmd" })).toBe(false);
		expect(
			isAgentDownFrame({ t: "readonly_probe", reqId: "req-2", probeKey: "shell_exec", params: {}, timeoutMs: 5000 }),
		).toBe(false);
		expect(isAgentDownFrame({ t: "sbom_collect", reqId: "req-1", scopes: ["os_pkg", "os_pkg"] })).toBe(false);
		expect(isAgentDownFrame({ t: "exit_grant_notice", authId: "a", expiresAt: 1, code: "12345678" })).toBe(false);
		expect(encodeAgentFrame({ t: "ios", reqId: "r" }).ok).toBe(false);
	});
	it("accepts only structured read-only command templates, never a free-form shell command", () => {
		const base = { t: "readonly_probe", reqId: "req-command", probeKey: "readonly_command", timeoutMs: 5000 };
		const accepted = [
			{ ...base, params: { commandId: "package_version", subject: "nginx" } },
			{
				...base,
				params: {
					commandId: "file_grep",
					subject: "/etc/ssh/sshd_config",
					pattern: "^PermitRootLogin\\s+no$",
					expect: "must_match",
				},
			},
			{
				...base,
				params: { commandId: "file_grep", subject: "C:\\Program Files\\Sentinel\\config.ini", pattern: "enabled" },
			},
		];
		for (const frame of accepted) {
			expect(isAgentDownFrame(frame)).toBe(true);
			const encoded = encodeAgentFrame(frame);
			expect(encoded.ok).toBe(true);
			if (encoded.ok) expect(decodeAgentDownFrame(encoded.text)).toEqual(frame);
		}
		const rejected = [
			{ commandId: "package_version", subject: "nginx", command: "cmd /c whoami" },
			{ commandId: "package_version", subject: "nginx", executable: "cmd.exe" },
			{ commandId: "package_version", subject: "nginx", args: ["--version"] },
			{ commandId: "package_version", subject: "nginx", shell: true },
			{ commandId: "package_version", subject: "nginx;whoami" },
			{ commandId: "package_version", subject: "nginx.." },
			{ commandId: "file_grep", subject: "relative/config.ini", pattern: "x" },
			{ commandId: "file_grep", subject: "/etc/../secret", pattern: "x" },
			{ commandId: "file_grep", subject: "/etc/nginx/conf..old.conf", pattern: "x" },
			{ commandId: "file_grep", subject: "/etc/*.conf", pattern: "x" },
			{ commandId: "file_grep", subject: "/etc/ssh/sshd_config" },
			{ commandId: "file_grep", subject: "/etc/ssh/sshd_config", pattern: "x", shell: "cmd.exe" },
			{ commandId: "file_grep", subject: "/etc/ssh/sshd_config", expect: "execute" },
		];
		for (const params of rejected) {
			expect(isAgentDownFrame({ ...base, params })).toBe(false);
			expect(encodeAgentFrame({ ...base, params }).ok).toBe(false);
		}
	});

	it("enforces 8 MiB before JSON parse or send", () => {
		expect(encodeFrame({ text: "x".repeat(DEVICE_MAX_FRAME_BYTES) }).ok).toBe(false);
		expect(encodeFrame({ text: "small" }).ok).toBe(true);
		expect(decodeAgentUpFrame(JSON.stringify(hello) + " ".repeat(DEVICE_MAX_FRAME_BYTES))).toBeUndefined();
		expect(decodeAgentDownFrame("{not-json")).toBeUndefined();
		const cyclic: { self?: unknown } = {};
		cyclic.self = cyclic;
		expect(encodeFrame(cyclic).ok).toBe(false);
	});
});

describe("StreamAssembler", () => {
	it("rejects out-of-order and duplicate chunks without corrupting reassembly", () => {
		const assembler = new StreamAssembler();
		expect(assembler.push("req-1", 1, "ZGVm").ok).toBe(false);
		expect(assembler.push("req-1", 0, "YWJj").ok).toBe(true);
		expect(assembler.push("req-1", 0, "YWJj").ok).toBe(false);
		expect(assembler.bytesOf("req-1")).toBe(3);
		expect(assembler.push("req-1", 1, "ZGVm").ok).toBe(true);
		expect(assembler.take("req-1")?.toString()).toBe("abcdef");
		expect(assembler.size).toBe(0);
	});

	it("bounds bytes, validates canonical base64, and can stream without buffering", () => {
		const assembler = new StreamAssembler();
		expect(assembler.push("req-1", 0, "YQ==", { buffer: false, limitBytes: 2 }).ok).toBe(true);
		expect(assembler.push("req-1", 1, "YWI=", { limitBytes: 2 }).ok).toBe(false);
		expect(assembler.bytesOf("req-1")).toBe(1);
		expect(assembler.push("req-1", 1, "Yg==", { buffer: false, limitBytes: 2 }).ok).toBe(true);
		expect(assembler.take("req-1")?.length).toBe(0);
		expect(assembler.push("req-2", 0, "YQ=", {}).ok).toBe(false);
		expect(assembler.push("req-2", 0, "YQ==", { limitBytes: DEVICE_MAX_STREAM_BYTES + 1 }).ok).toBe(false);
		expect(assembler.push("req-2", -1, "YQ==").ok).toBe(false);
	});
});

describe("PendingRequests", () => {
	afterEach(() => vi.useRealTimers());

	it("settles once, runs timeout cleanup, and rejects duplicate request IDs", () => {
		vi.useFakeTimers();
		const requests = new PendingRequests<string>();
		const resolved = vi.fn();
		const cleanup = vi.fn();
		requests.add("req-1", "agent-1", {
			timeoutMs: 100,
			timeoutValue: "timeout",
			resolve: resolved,
			onTimeout: cleanup,
		});
		expect(() =>
			requests.add("req-1", "agent-1", { timeoutMs: 100, timeoutValue: "duplicate", resolve: resolved }),
		).toThrow();
		vi.advanceTimersByTime(100);
		expect(cleanup).toHaveBeenCalledOnce();
		expect(resolved).toHaveBeenCalledTimes(1);
		expect(resolved).toHaveBeenCalledWith("timeout");
		expect(requests.size).toBe(0);
		expect(requests.fail("req-1", "late")).toBe(false);
	});

	it("fails only the disconnected agent and cancels its timers", () => {
		vi.useFakeTimers();
		const requests = new PendingRequests<string>();
		const resolved = vi.fn();
		requests.add("req-1", "agent-1", { timeoutMs: 50, timeoutValue: "timeout", resolve: resolved });
		requests.add("req-2", "agent-1", { timeoutMs: 50, timeoutValue: "timeout", resolve: resolved });
		requests.add("req-3", "agent-2", { timeoutMs: 50, timeoutValue: "timeout", resolve: resolved });
		expect(requests.failAgent("agent-1", "disconnected")).toBe(2);
		expect(requests.has("req-3")).toBe(true);
		vi.advanceTimersByTime(50);
		expect(resolved).toHaveBeenCalledTimes(3);
		expect(resolved).toHaveBeenNthCalledWith(3, "timeout");
		expect(requests.size).toBe(0);
	});
});
