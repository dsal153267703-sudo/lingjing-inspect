import { existsSync, mkdtempSync, readFileSync, rmSync, statSync } from "node:fs";
import { createServer, type Server } from "node:http";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { nextCronTime, parseCronExpression, scheduleCron } from "../src/im/cron.js";
import { pendingImPath, readPendingIm, sendAppNotifications, sendImNotification } from "../src/im/notify-app.js";
import {
	buildWebhookPayload,
	dingtalkSignedUrl,
	feishuSignature,
	type ImConfig,
	loadImConfig,
	privateEndpointUrl,
	routedWebhook,
	saveImConfig,
	sendWebhookNotifications,
} from "../src/im/notify-webhook.js";

const temporaryDirectories: string[] = [];
const servers: Server[] = [];

function dataDir(): string {
	const path = mkdtempSync(join(process.cwd(), "apps", "server", "test", ".tmp-im-"));
	temporaryDirectories.push(path);
	return path;
}

async function stubServer(
	handle: (path: string, body: Record<string, unknown>) => Record<string, unknown> | { status: number },
): Promise<string> {
	const server = createServer(async (request, response) => {
		const chunks: Buffer[] = [];
		for await (const chunk of request) chunks.push(Buffer.from(chunk as Uint8Array));
		const parsed = chunks.length ? (JSON.parse(Buffer.concat(chunks).toString("utf8")) as Record<string, unknown>) : {};
		const result = handle(request.url ?? "", parsed);
		const status = "status" in result && typeof result.status === "number" ? result.status : 200;
		response.writeHead(status, { "content-type": "application/json" });
		response.end(JSON.stringify(status === 302 ? {} : result));
	});
	servers.push(server);
	await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
	const address = server.address();
	if (!address || typeof address === "string") throw new Error("stub address unavailable");
	return `http://127.0.0.1:${address.port}`;
}

afterEach(async () => {
	await Promise.all(servers.splice(0).map((server) => new Promise<void>((resolve) => server.close(() => resolve()))));
	for (const path of temporaryDirectories.splice(0)) rmSync(path, { recursive: true, force: true });
});

describe("five-field Cron", () => {
	it("migrates deterministic parser and next local firing", () => {
		const schedule = parseCronExpression("0 13 * * mon-fri");
		const from = new Date(2026, 0, 5, 12, 7).getTime();
		expect(nextCronTime(schedule, from)).toBe(new Date(2026, 0, 5, 13, 0).getTime());
		expect(() => parseCronExpression("*/0 * * * *")).toThrow();
	});

	it("scheduler can be cancelled before firing", () => {
		const stop = scheduleCron("* * * * *", () => {
			throw new Error("cancelled task ran");
		});
		stop();
	});
});

describe("private dual-channel IM", () => {
	it("persists validated settings in a private file", () => {
		const dir = dataDir();
		const config: ImConfig = { webhooks: [], apps: [] };
		saveImConfig(dir, config);
		expect(loadImConfig(dir)).toEqual(config);
		if (process.platform !== "win32") expect(statSync(join(dir, "im-config.json")).mode & 0o777).toBe(0o600);
		expect(() => privateEndpointUrl("https://example.com/webhook")).toThrow();
	});

	it("signs and directs mentions for all three group providers", () => {
		const target = { id: "d", channel: "dingtalk" as const, enabled: true, webhook: "https://oapi.dingtalk.com/x" };
		const payload = buildWebhookPayload(
			target,
			{ title: "专项", markdown: "请处理" },
			{
				mobile: "13800138000",
				dingtalkUserId: "owner_1",
			},
		) as { at: { atMobiles: string[]; atUserIds: string[] } };
		expect(payload.at.atMobiles).toEqual(["13800138000"]);
		expect(payload.at.atUserIds).toEqual(["owner_1"]);
		const feishu = buildWebhookPayload(
			{ ...target, channel: "feishu" },
			{ title: "专项", markdown: "请处理" },
			{ feishuOpenId: "ou_1" },
		) as { card: { elements: Array<{ content: string }> } };
		expect(feishu.card.elements[0]?.content).toContain("<at id=ou_1>");
		const wecom = buildWebhookPayload(
			{ ...target, channel: "wecom" },
			{ title: "专项", markdown: "请处理" },
			{ mobile: "13800138000" },
		) as { mentioned_mobile_list: string[] };
		expect(wecom.mentioned_mobile_list).toEqual(["13800138000"]);
		expect(dingtalkSignedUrl(target.webhook, "secret", 1000)).toContain("timestamp=1000");
		expect(feishuSignature(1000, "secret")).toMatch(/^[A-Za-z0-9+/]+=*$/);
	});

	it("routes a public provider path through a private gateway and sends group @", async () => {
		const paths: string[] = [];
		const base = await stubServer((path, body) => {
			paths.push(path);
			expect(body).toMatchObject({ msgtype: "markdown" });
			return { errcode: 0 };
		});
		const webhook = "https://oapi.dingtalk.com/robot/send?access_token=fixture";
		expect(routedWebhook(webhook, `${base}/im`)).toBe(`${base}/im/robot/send?access_token=fixture`);
		const config: ImConfig = {
			webhooks: [{ id: "group", channel: "dingtalk", enabled: true, webhook, apiBaseUrl: `${base}/im` }],
			apps: [],
		};
		const result = await sendWebhookNotifications(
			config,
			{ title: "专项", markdown: "请处理" },
			{
				dingtalkUserId: "owner_1",
			},
		);
		expect(result).toEqual([{ id: "group", channel: "dingtalk", mode: "webhook", ok: true }]);
		expect(paths).toEqual(["/im/robot/send?access_token=fixture"]);
	});

	it("sends private 1v1 cards to Feishu, DingTalk and WeCom", async () => {
		const sends: Array<{ path: string; body: Record<string, unknown> }> = [];
		const base = await stubServer((path, body) => {
			if (path.includes("tenant_access_token")) return { code: 0, tenant_access_token: "token" };
			if (path.includes("gettoken")) return { errcode: 0, access_token: "token" };
			sends.push({ path, body });
			return path.includes("open-apis") ? { code: 0 } : { errcode: 0 };
		});
		const config: ImConfig = {
			webhooks: [],
			apps: [
				{ id: "f", channel: "feishu", enabled: true, apiBaseUrl: base, appId: "id", appSecret: "secret" },
				{ id: "d", channel: "dingtalk", enabled: true, apiBaseUrl: base, appId: "id", appSecret: "secret", agentId: 1 },
				{
					id: "w",
					channel: "wecom",
					enabled: true,
					apiBaseUrl: base,
					corpId: "corp",
					corpSecret: "secret",
					agentId: 2,
				},
			],
		};
		const result = await sendAppNotifications(
			config,
			{ title: "排查", markdown: "只读核查" },
			{
				feishuOpenId: "ou_1",
				dingtalkUserId: "dt_1",
				wecomUserId: "wc_1",
			},
		);
		expect(result.map((entry) => entry.ok)).toEqual([true, true, true]);
		expect(sends).toHaveLength(3);
		expect(sends.find((entry) => entry.path.includes("open-apis/im"))?.body.receive_id).toBe("ou_1");
		expect(sends.find((entry) => entry.path.includes("corpconversation"))?.body.userid_list).toBe("dt_1");
		expect(sends.find((entry) => entry.path.includes("cgi-bin/message"))?.body.touser).toBe("wc_1");
	});

	it("does not send later private messages or queue a bearer link after authorization is revoked during token retrieval", async () => {
		const dir = dataDir();
		let authRepliesSeen = 0;
		let privateMessages = 0;
		let releaseAuth = (): void => undefined;
		const authGate = new Promise<void>((resolve) => {
			releaseAuth = resolve;
		});
		let authReady = (): void => undefined;
		const bothAuthRequests = new Promise<void>((resolve) => {
			authReady = resolve;
		});
		const server = createServer(async (request, response) => {
			if ((request.url ?? "").includes("gettoken")) {
				authRepliesSeen += 1;
				if (authRepliesSeen === 2) authReady();
				await authGate;
				response.writeHead(200, { "content-type": "application/json" });
				response.end(JSON.stringify({ errcode: 0, access_token: "fixture" }));
				return;
			}
			privateMessages += 1;
			response.writeHead(200, { "content-type": "application/json" });
			response.end(JSON.stringify({ errcode: 0 }));
		});
		servers.push(server);
		await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
		const address = server.address();
		if (!address || typeof address === "string") throw new Error("stub address unavailable");
		const base = `http://127.0.0.1:${address.port}`;
		saveImConfig(dir, {
			webhooks: [],
			apps: [
				{ id: "d", channel: "dingtalk", enabled: true, apiBaseUrl: base, appId: "id", appSecret: "secret", agentId: 1 },
				{
					id: "w",
					channel: "wecom",
					enabled: true,
					apiBaseUrl: base,
					corpId: "corp",
					corpSecret: "secret",
					agentId: 2,
				},
			],
		});
		let authorized = true;
		const sending = sendImNotification(
			dir,
			{ title: "排查", markdown: "仅授权后发送", actionUrl: "http://127.0.0.1:7777/fill/fixture" },
			{ dingtalkUserId: "d_owner", wecomUserId: "w_owner" },
			() => {
				if (!authorized) throw new Error("authorization revoked");
			},
		);
		await bothAuthRequests;
		authorized = false;
		releaseAuth();
		await expect(sending).rejects.toThrow("authorization revoked");
		expect(authRepliesSeen).toBe(2);
		expect(privateMessages).toBe(0);
		expect(existsSync(pendingImPath(dir))).toBe(false);
	});

	it("offline public webhook is not contacted and pending work is exported", async () => {
		const dir = dataDir();
		saveImConfig(dir, {
			webhooks: [
				{
					id: "public",
					channel: "feishu",
					enabled: true,
					webhook: "https://open.feishu.cn/open-apis/bot/v2/hook/fixture",
				},
			],
			apps: [],
		});
		const outcome = await sendImNotification(dir, { title: "异常离线", markdown: "Agent disconnected" });
		expect(outcome.queued).toBe(true);
		expect(outcome.deliveries).toMatchObject([{ ok: false }]);
		const queue = readFileSync(pendingImPath(dir), "utf8");
		expect(queue).not.toContain("异常离线");
		expect(readPendingIm(dir)[0]?.message.title).toBe("异常离线");
		if (process.platform !== "win32") expect(statSync(pendingImPath(dir)).mode & 0o777).toBe(0o600);
	});

	it("unconfigured IM degrades to a pending export without blocking", async () => {
		const dir = dataDir();
		const outcome = await sendImNotification(dir, { title: "排查", markdown: "等待企业网关" });
		expect(outcome).toMatchObject({ queued: true, deliveries: [] });
		expect(readFileSync(pendingImPath(dir), "utf8").trim().split("\n")).toHaveLength(1);
		expect(readPendingIm(dir)[0]?.message.markdown).toBe("等待企业网关");
	});
});
