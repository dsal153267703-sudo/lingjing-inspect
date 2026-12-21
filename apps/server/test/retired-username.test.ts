import { randomBytes } from "node:crypto";
import { mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { expect, it } from "vitest";
import {
	authenticateConsoleCredentials,
	createAuth,
	createConsoleUser,
	deleteConsoleUser,
	readUserDirectory,
	resolveSessionPrincipal,
	updateConsoleUser,
} from "../src/auth.js";
import { parseServerConfig } from "../src/config.js";
import { createManagerServer } from "../src/server.js";

const scratch = realpathSync(dirname(fileURLToPath(import.meta.url)));
const password = () => randomBytes(24).toString("base64url");

function withFixture(): string {
	return mkdtempSync(join(scratch, ".retired-user-"));
}

function cleanFixture(path: string): void {
	const actual = realpathSync(path);
	if (dirname(actual) !== scratch || !actual.startsWith(`${scratch}${sep}.retired-user-`)) {
		throw new Error("Unexpected test fixture path");
	}
	rmSync(actual, { recursive: true, force: true });
}

async function request(origin: string, path: string, cookie: string, method = "GET", body?: object) {
	const response = await fetch(origin + path, {
		method,
		headers: { origin, cookie, "content-type": "application/json" },
		...(body ? { body: JSON.stringify(body) } : {}),
	});
	return { response, body: (await response.json()) as unknown };
}

it("reads a legacy users.json without a retired-name field and preserves compatibility on write", () => {
	const dir = withFixture();
	try {
		const auth = createAuth(dir, "qa_admin", password());
		const user = createConsoleUser(dir, auth, {
			username: "legacy_user",
			password: password(),
			role: "user",
			createdBy: auth.username,
		});
		const path = join(dir, "users.json");
		const legacy = JSON.parse(readFileSync(path, "utf8")) as Record<string, unknown>;
		delete legacy.retiredUsernames;
		writeFileSync(path, JSON.stringify(legacy));
		expect(readUserDirectory(dir)).toMatchObject({ users: [{ id: user.id }], retiredUsernames: [] });
		updateConsoleUser(dir, user.id, { displayName: "Legacy Updated" });
		expect(JSON.parse(readFileSync(path, "utf8"))).toMatchObject({ retiredUsernames: [] });
	} finally {
		cleanFixture(dir);
	}
});

it("fails closed when a secondary admin is downgraded without an explicit permission grant", () => {
	const dir = withFixture();
	try {
		const auth = createAuth(dir, "qa_admin", password());
		const adminPassword = password();
		const secondary = createConsoleUser(dir, auth, {
			username: "secondary_admin",
			password: adminPassword,
			role: "admin",
			createdBy: auth.username,
		});
		const session = authenticateConsoleCredentials(dir, auth, secondary.username, adminPassword);
		expect(session?.principal.role).toBe("admin");
		const downgraded = updateConsoleUser(dir, secondary.id, { role: "user" }, "primary-admin");
		expect(downgraded.permissions).toEqual([]);
		expect(readUserDirectory(dir).users.find((user) => user.id === secondary.id)?.permissions).toEqual([]);
		expect(resolveSessionPrincipal(dir, auth, { cookie: `sentinel-auth=${session?.sessionToken ?? ""}` })).toBeNull();
		updateConsoleUser(dir, secondary.id, { role: "admin" }, "primary-admin");
		const explicit = updateConsoleUser(
			dir,
			secondary.id,
			{ role: "user", permissions: ["dashboard:view"] },
			"primary-admin",
		);
		expect(explicit.permissions).toEqual(["dashboard:view"]);
	} finally {
		cleanFixture(dir);
	}
}, 30_000);

it("enforces the fail-closed role downgrade through the HTTP user-management route", async () => {
	const dir = withFixture();
	const adminPassword = password();
	const auth = createAuth(dir, "qa_admin", adminPassword);
	const secondaryPassword = password();
	const secondary = createConsoleUser(dir, auth, {
		username: "secondary_http_admin",
		password: secondaryPassword,
		role: "admin",
		createdBy: auth.username,
	});
	const config = {
		...parseServerConfig(["--offline", "--no-tls", "--no-gate"], {
			SENTINEL_DATA_DIR: dir,
			SENTINEL_HOST: "127.0.0.1",
		}),
		host: "127.0.0.1",
		port: 0,
	};
	const manager = createManagerServer(config, { notify: () => {} });
	try {
		const { port } = await manager.listen();
		const origin = `http://127.0.0.1:${port}`;
		const adminLogin = await fetch(`${origin}/api/auth/login`, {
			method: "POST",
			headers: { origin, "content-type": "application/json" },
			body: JSON.stringify({ username: auth.username, password: adminPassword }),
		});
		expect(adminLogin.status).toBe(200);
		const adminCookie = adminLogin.headers.get("set-cookie")?.split(";")[0];
		if (!adminCookie) throw new Error("Expected administrator fixture cookie");
		const patched = await request(origin, `/api/users/${secondary.id}`, adminCookie, "PATCH", { role: "user" });
		expect(patched.response.status).toBe(200);
		expect((patched.body as { user: { permissions: string[] } }).user.permissions).toEqual([]);
		const secondaryLogin = await fetch(`${origin}/api/auth/login`, {
			method: "POST",
			headers: { origin, "content-type": "application/json" },
			body: JSON.stringify({ username: secondary.username, password: secondaryPassword }),
		});
		expect(secondaryLogin.status).toBe(200);
		const secondaryCookie = secondaryLogin.headers.get("set-cookie")?.split(";")[0];
		if (!secondaryCookie) throw new Error("Expected downgraded fixture cookie");
		expect((await request(origin, "/api/dashboard/summary", secondaryCookie)).response.status).toBe(403);
	} finally {
		await manager.close();
		cleanFixture(dir);
	}
}, 30_000);

it("prevents deleted name reuse across manager restart and keeps private campaigns separate", async () => {
	const dir = withFixture();
	const auth = createAuth(dir, "qa_admin", password());
	const oldPassword = password();
	const former = createConsoleUser(dir, auth, {
		username: "Former_User",
		password: oldPassword,
		role: "user",
		permissions: ["campaigns:manage"],
		createdBy: auth.username,
	});
	const config = {
		...parseServerConfig(["--offline", "--no-tls", "--no-gate"], {
			SENTINEL_DATA_DIR: dir,
			SENTINEL_HOST: "127.0.0.1",
		}),
		host: "127.0.0.1",
		port: 0,
	};
	const start = () => createManagerServer(config, { notify: () => {} });
	let manager = start();
	try {
		const { port } = await manager.listen();
		let origin = `http://127.0.0.1:${port}`;
		const login = await fetch(`${origin}/api/auth/login`, {
			method: "POST",
			headers: { origin, "content-type": "application/json" },
			body: JSON.stringify({ username: former.username, password: oldPassword }),
		});
		expect(login.status).toBe(200);
		const oldCookie = login.headers.get("set-cookie")?.split(";")[0];
		if (!oldCookie) throw new Error("Expected signed-in fixture cookie");
		const created = await request(origin, "/api/campaigns", oldCookie, "POST", {
			title: "Former user's private campaign",
			riskType: "fixture",
			scopeSummary: "private",
			deadlineAt: Date.now() + 86_400_000,
			checklistItems: [
				{
					title: "fixture",
					category: "fixture",
					requirement: "read-only",
					fillGuide: "fixture",
					requiredEvidence: "text",
				},
			],
		});
		expect(created.response.status).toBe(201);
		const campaignId = (created.body as { campaign: { id: string } }).campaign.id;
		expect(deleteConsoleUser(dir, former.id, auth.username)).toBe(true);
		expect(readUserDirectory(dir).retiredUsernames).toEqual(["former_user"]);
		expect(() =>
			createConsoleUser(dir, auth, {
				username: "Former_User",
				password: password(),
				role: "user",
				createdBy: auth.username,
			}),
		).toThrow(/不可复用/);
		await manager.close();
		manager = start();
		const next = await manager.listen();
		origin = `http://127.0.0.1:${next.port}`;
		expect(() =>
			createConsoleUser(dir, auth, {
				username: "former_user",
				password: password(),
				role: "user",
				createdBy: auth.username,
			}),
		).toThrow(/不可复用/);
		const otherPassword = password();
		createConsoleUser(dir, auth, {
			username: "different_user",
			password: otherPassword,
			role: "user",
			permissions: ["campaigns:manage"],
			createdBy: auth.username,
		});
		const otherLogin = await fetch(`${origin}/api/auth/login`, {
			method: "POST",
			headers: { origin, "content-type": "application/json" },
			body: JSON.stringify({ username: "different_user", password: otherPassword }),
		});
		expect(otherLogin.status).toBe(200);
		const otherCookie = otherLogin.headers.get("set-cookie")?.split(";")[0];
		if (!otherCookie) throw new Error("Expected second fixture cookie");
		const visible = await request(origin, "/api/campaigns", otherCookie);
		expect(visible.response.status).toBe(200);
		expect((visible.body as { campaigns: Array<{ id: string }> }).campaigns.map((c) => c.id)).not.toContain(campaignId);
		expect((await request(origin, `/api/campaigns/${campaignId}`, otherCookie)).response.status).toBe(403);
		expect(JSON.parse(readFileSync(join(dir, "users.json"), "utf8"))).toMatchObject({
			retiredUsernames: ["former_user"],
		});
	} finally {
		await manager.close();
		cleanFixture(dir);
	}
}, 30_000);
