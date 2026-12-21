/** One-to-one enterprise application cards and fail-open pending delivery ledger. */
import { createCipheriv, createDecipheriv, randomBytes, randomUUID } from "node:crypto";
import { appendFileSync, chmodSync, existsSync, mkdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { ensureMasterKey } from "../config.js";
import {
	type AppTarget,
	type ImConfig,
	type ImDelivery,
	type ImMessage,
	type ImRecipient,
	loadImConfig,
	privateEndpointUrl,
	requestImJson,
	sendWebhookNotifications,
} from "./notify-webhook.js";

export interface ImOutcome {
	deliveries: ImDelivery[];
	queued: boolean;
	queuePath?: string;
	error?: string;
}

function object(value: unknown): Record<string, unknown> {
	return value !== null && typeof value === "object" && !Array.isArray(value) ? (value as Record<string, unknown>) : {};
}

function endpoint(app: AppTarget, path: string): string {
	const base = privateEndpointUrl(app.apiBaseUrl);
	if (base.search) throw new Error("企业应用网关根地址不可携带查询参数");
	const prefix = base.pathname.endsWith("/") ? base.pathname : `${base.pathname}/`;
	return new URL(`${prefix}${path.replace(/^\/+/, "")}`, base.origin).toString();
}

function recipientId(app: AppTarget, recipient?: ImRecipient): string | null {
	const id =
		app.channel === "feishu"
			? recipient?.feishuOpenId
			: app.channel === "dingtalk"
				? recipient?.dingtalkUserId
				: recipient?.wecomUserId;
	const selected = id ?? app.alertRecipientId;
	if (!selected) return null;
	if (!/^[A-Za-z0-9_-]{1,128}$/.test(selected)) throw new Error("企业应用接收人 ID 无效");
	return selected;
}

function token(data: unknown, field: string, provider: AppTarget["channel"]): string {
	const reply = object(data);
	const code = provider === "feishu" ? reply.code : reply.errcode;
	const value = reply[field];
	if (code !== 0 || typeof value !== "string" || !value || value.length > 4096) throw new Error("企业应用令牌响应无效");
	return value;
}

function successful(data: unknown, provider: AppTarget["channel"]): boolean {
	const reply = object(data);
	return (provider === "feishu" ? reply.code : reply.errcode) === 0;
}

async function sendFeishu(
	app: AppTarget,
	userId: string,
	message: ImMessage,
	assertCanContinue?: () => void,
): Promise<void> {
	if (!app.appId || !app.appSecret) throw new Error("飞书企业应用凭证不完整");
	const auth = await requestImJson(endpoint(app, "open-apis/auth/v3/tenant_access_token/internal"), {
		method: "POST",
		body: { app_id: app.appId, app_secret: app.appSecret },
		caCertPem: app.caCertPem,
		assertCanContinue,
	});
	if (!auth.ok) throw new Error(`飞书令牌 HTTP ${auth.status}`);
	const accessToken = token(auth.data, "tenant_access_token", "feishu");
	const card = {
		config: { wide_screen_mode: true },
		header: {
			template: message.urgent ? "red" : "blue",
			title: { tag: "plain_text", content: message.title.slice(0, 200) },
		},
		elements: [
			{ tag: "markdown", content: message.markdown.slice(0, 8000) },
			...(message.actionUrl
				? [
						{
							tag: "action",
							actions: [
								{
									tag: "button",
									text: { tag: "plain_text", content: "查看详情" },
									url: message.actionUrl,
									type: "primary",
								},
							],
						},
					]
				: []),
		],
	};
	const reply = await requestImJson(endpoint(app, "open-apis/im/v1/messages?receive_id_type=open_id"), {
		method: "POST",
		headers: { authorization: `Bearer ${accessToken}` },
		body: { receive_id: userId, msg_type: "interactive", content: JSON.stringify(card) },
		caCertPem: app.caCertPem,
		assertCanContinue,
	});
	if (!reply.ok || !successful(reply.data, "feishu")) throw new Error(`飞书私信 HTTP ${reply.status}`);
}

async function sendDingtalk(
	app: AppTarget,
	userId: string,
	message: ImMessage,
	assertCanContinue?: () => void,
): Promise<void> {
	if (!app.appId || !app.appSecret || !app.agentId) throw new Error("钉钉企业应用凭证不完整");
	const authUrl = new URL(endpoint(app, "gettoken"));
	authUrl.searchParams.set("appkey", app.appId);
	authUrl.searchParams.set("appsecret", app.appSecret);
	const auth = await requestImJson(authUrl.toString(), { caCertPem: app.caCertPem, assertCanContinue });
	if (!auth.ok) throw new Error(`钉钉令牌 HTTP ${auth.status}`);
	const accessToken = token(auth.data, "access_token", "dingtalk");
	const sendUrl = new URL(endpoint(app, "topapi/message/corpconversation/asyncsend_v2"));
	sendUrl.searchParams.set("access_token", accessToken);
	const msg = message.actionUrl
		? {
				msgtype: "action_card",
				action_card: {
					title: message.title,
					markdown: message.markdown.slice(0, 8000),
					single_title: "查看详情",
					single_url: message.actionUrl,
				},
			}
		: { msgtype: "markdown", markdown: { title: message.title, text: message.markdown.slice(0, 8000) } };
	const reply = await requestImJson(sendUrl.toString(), {
		method: "POST",
		body: { agent_id: app.agentId, userid_list: userId, to_all_user: false, msg },
		caCertPem: app.caCertPem,
		assertCanContinue,
	});
	if (!reply.ok || !successful(reply.data, "dingtalk")) throw new Error(`钉钉私信 HTTP ${reply.status}`);
}

async function sendWecom(
	app: AppTarget,
	userId: string,
	message: ImMessage,
	assertCanContinue?: () => void,
): Promise<void> {
	if (!app.corpId || !app.corpSecret || !app.agentId) throw new Error("企业微信应用凭证不完整");
	const authUrl = new URL(endpoint(app, "cgi-bin/gettoken"));
	authUrl.searchParams.set("corpid", app.corpId);
	authUrl.searchParams.set("corpsecret", app.corpSecret);
	const auth = await requestImJson(authUrl.toString(), { caCertPem: app.caCertPem, assertCanContinue });
	if (!auth.ok) throw new Error(`企业微信令牌 HTTP ${auth.status}`);
	const accessToken = token(auth.data, "access_token", "wecom");
	const sendUrl = new URL(endpoint(app, "cgi-bin/message/send"));
	sendUrl.searchParams.set("access_token", accessToken);
	const body = message.actionUrl
		? {
				touser: userId,
				msgtype: "textcard",
				agentid: app.agentId,
				textcard: {
					title: message.title,
					description: message.markdown.slice(0, 4000),
					url: message.actionUrl,
					btntxt: "查看详情",
				},
			}
		: {
				touser: userId,
				msgtype: "text",
				agentid: app.agentId,
				text: { content: message.markdown.slice(0, 4000) },
			};
	const reply = await requestImJson(sendUrl.toString(), {
		method: "POST",
		body,
		caCertPem: app.caCertPem,
		assertCanContinue,
	});
	if (!reply.ok || !successful(reply.data, "wecom")) throw new Error(`企业微信私信 HTTP ${reply.status}`);
}

export async function sendAppNotifications(
	config: ImConfig,
	message: ImMessage,
	recipient?: ImRecipient,
	assertCanContinue?: () => void,
): Promise<ImDelivery[]> {
	return Promise.all(
		config.apps
			.filter((app) => app.enabled)
			.map(async (app): Promise<ImDelivery> => {
				try {
					const id = recipientId(app, recipient);
					if (!id) throw new Error("未配置企业应用接收人");
					if (message.actionUrl) privateEndpointUrl(message.actionUrl);
					if (app.channel === "feishu") await sendFeishu(app, id, message, assertCanContinue);
					else if (app.channel === "dingtalk") await sendDingtalk(app, id, message, assertCanContinue);
					else await sendWecom(app, id, message, assertCanContinue);
					return { id: app.id, channel: app.channel, mode: "app", ok: true };
				} catch {
					// Credential-bearing provider URLs and responses must never leak to the console or audit feed.
					return { id: app.id, channel: app.channel, mode: "app", ok: false, error: "企业应用私信发送失败" };
				}
			}),
	);
}

export function pendingImPath(dataDir: string): string {
	return join(dataDir, "im-pending.jsonl");
}

function enqueue(dataDir: string, message: ImMessage, pendingTargetIds: string[], recipient?: ImRecipient): string {
	mkdirSync(dataDir, { recursive: true, mode: 0o700 });
	const path = pendingImPath(dataDir);
	const id = randomUUID();
	const at = Date.now();
	const nonce = randomBytes(12);
	const key = ensureMasterKey(dataDir);
	const cipher = createCipheriv("aes-256-gcm", key, nonce);
	cipher.setAAD(Buffer.from(`IM_QUEUE|${id}|${at}`));
	const plaintext = Buffer.from(JSON.stringify({ message, recipient: recipient ?? null }), "utf8");
	const encrypted = Buffer.concat([cipher.update(plaintext), cipher.final()]);
	const record = {
		id,
		at,
		pendingTargetIds,
		payloadEnc: `v1:${nonce.toString("base64url")}:${encrypted.toString("base64url")}:${cipher.getAuthTag().toString("base64url")}`,
	};
	key.fill(0);
	appendFileSync(path, `${JSON.stringify(record)}\n`, { encoding: "utf8", mode: 0o600 });
	chmodSync(path, 0o600);
	return path;
}

/** Authorized operators can inspect/retry a local pending item without plaintext bearer URLs at rest. */
export function readPendingIm(
	dataDir: string,
): Array<{ id: string; at: number; pendingTargetIds: string[]; message: ImMessage; recipient: ImRecipient | null }> {
	const path = pendingImPath(dataDir);
	if (!existsSync(path)) return [];
	const key = ensureMasterKey(dataDir);
	try {
		return readFileSync(path, "utf8")
			.split(/\r?\n/)
			.filter(Boolean)
			.map((line) => {
				const record = JSON.parse(line) as { id: string; at: number; pendingTargetIds: string[]; payloadEnc: string };
				if (
					!/^[0-9a-f-]{36}$/.test(record.id) ||
					!Number.isSafeInteger(record.at) ||
					!Array.isArray(record.pendingTargetIds)
				)
					throw new Error("Invalid pending IM record");
				const [version, ivText, encryptedText, tagText, extra] = record.payloadEnc.split(":");
				if (version !== "v1" || !ivText || !encryptedText || !tagText || extra !== undefined)
					throw new Error("Invalid pending IM ciphertext");
				const decipher = createDecipheriv("aes-256-gcm", key, Buffer.from(ivText, "base64url"));
				decipher.setAAD(Buffer.from(`IM_QUEUE|${record.id}|${record.at}`));
				decipher.setAuthTag(Buffer.from(tagText, "base64url"));
				const payload = JSON.parse(
					Buffer.concat([decipher.update(Buffer.from(encryptedText, "base64url")), decipher.final()]).toString("utf8"),
				) as { message: ImMessage; recipient: ImRecipient | null };
				if (
					!payload.message ||
					typeof payload.message.title !== "string" ||
					typeof payload.message.markdown !== "string"
				)
					throw new Error("Invalid pending IM payload");
				return {
					id: record.id,
					at: record.at,
					pendingTargetIds: record.pendingTargetIds,
					message: payload.message,
					recipient: payload.recipient,
				};
			});
	} finally {
		key.fill(0);
	}
}

/** Network failures never abort the business flow; an owner-only JSONL queue is kept for export/retry. */
export async function sendImNotification(
	dataDir: string,
	message: ImMessage,
	recipient?: ImRecipient,
	assertCanContinue?: () => void,
): Promise<ImOutcome> {
	if (!message.title.trim() || !message.markdown.trim()) throw new Error("IM 通知内容不能为空");
	assertCanContinue?.();
	let deliveries: ImDelivery[] = [];
	let configError: string | undefined;
	try {
		const config = loadImConfig(dataDir);
		const results = await Promise.all([
			sendWebhookNotifications(config, message, recipient, assertCanContinue),
			sendAppNotifications(config, message, recipient, assertCanContinue),
		]);
		deliveries = results.flat();
	} catch {
		configError = "IM 配置不可用";
	}
	// Failed provider attempts are queued only while the originating operator
	// still owns this dispatch. An already-started network request cannot be recalled.
	assertCanContinue?.();
	const pendingTargetIds = deliveries.filter((result) => !result.ok).map((result) => result.id);
	if (deliveries.length > 0 && pendingTargetIds.length === 0) return { deliveries, queued: false };
	try {
		return {
			deliveries,
			queued: true,
			queuePath: enqueue(dataDir, message, pendingTargetIds, recipient),
			...(configError ? { error: configError } : {}),
		};
	} catch {
		return { deliveries, queued: false, error: "IM 未送达且待发送清单写入失败" };
	}
}
