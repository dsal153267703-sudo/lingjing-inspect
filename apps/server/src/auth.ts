/** Stateless multi-user RBAC sessions and obscured console entry; neither substitutes for the other. */
import { createHmac, randomBytes, randomUUID, scryptSync, timingSafeEqual } from "node:crypto";
import { chmodSync, readFileSync, statSync, writeFileSync } from "node:fs";
import type { IncomingHttpHeaders } from "node:http";
import { join } from "node:path";
import { writePrivateJsonAtomic } from "./lib/fs-safe.js";
import { SAFE_ID_REGEX } from "./lib/text-sanitize.js";

export const SESSION_COOKIE = "sentinel-auth";
export const GATE_COOKIE = "sentinel-gate";
const SESSION_TTL_MS = 30 * 24 * 60 * 60 * 1000;

export const userRoles = ["admin", "user"] as const;
export type UserRole = (typeof userRoles)[number];

export const allPermissions = [
	"dashboard:view",
	"campaigns:manage",
	"inventory:read",
	"inventory:write",
	"inventory:delete",
	"triage:manage",
	"remediation:read",
	"remediation:submit",
	"remediation:dispute",
	"remediation:escalate",
	"remediation:retest",
	"remediation:finalize",
	"remediation:resolve",
	"remediation:scan",
	"remediation:manage",
	"rules:read",
	"rules:write",
	"rules:delete",
	"reports:read",
	"reports:write",
	"agents:read",
	"agents:manage",
	"exit_audit:read",
	"exit_audit:approve",
	"settings:models",
	"settings:im",
] as const;
export type UserPermission = (typeof allPermissions)[number];
const permissionSet = new Set<string>(allPermissions);

export interface StoredAuth {
	version: 1;
	username: string;
	salt: string;
	hash: string;
	secret: string;
	createdAt: number;
}

export interface StoredUser {
	id: string;
	username: string;
	displayName: string;
	role: UserRole;
	permissions: UserPermission[];
	assignedSystemIds: string[];
	assignedComponentIds: string[];
	componentScopedSystemIds?: string[];
	enabled: boolean;
	salt: string;
	hash: string;
	secret: string;
	createdAt: number;
	updatedAt: number;
	createdBy: string;
}

export interface UserDirectory {
	version: 1;
	users: StoredUser[];
	retiredUsernames: string[];
}

export interface UserView {
	id: string;
	username: string;
	displayName: string;
	role: UserRole;
	permissions: UserPermission[];
	assignedSystemIds: string[];
	assignedComponentIds: string[];
	componentScopedSystemIds: string[];
	enabled: boolean;
	isPrimaryAdmin: boolean;
	createdAt: number;
	updatedAt: number;
	createdBy: string;
}

export interface AuthPrincipal {
	id: string;
	username: string;
	displayName: string;
	role: UserRole;
	permissions: UserPermission[];
	assignedSystemIds: string[];
	assignedComponentIds: string[];
	componentScopedSystemIds: string[];
	isPrimaryAdmin: boolean;
}

function equal(left: string, right: string): boolean {
	const a = Buffer.from(left);
	const b = Buffer.from(right);
	return a.length === b.length && timingSafeEqual(a, b);
}
function authPath(dataDir: string): string {
	return join(dataDir, "auth.json");
}
function usersPath(dataDir: string): string {
	return join(dataDir, "users.json");
}
function hashPassword(password: string, salt: string): string {
	return scryptSync(password, Buffer.from(salt, "hex"), 64).toString("hex");
}
function normalizePermissions(role: UserRole, input: readonly string[]): UserPermission[] {
	if (role === "admin") return [...allPermissions];
	const dedup = new Set<UserPermission>();
	for (const item of input) {
		if (!permissionSet.has(item)) throw new Error(`Unknown permission: ${item}`);
		dedup.add(item as UserPermission);
	}
	return [...dedup];
}
function normalizeIdList(input: readonly string[] | undefined): string[] {
	if (!input) return [];
	const dedup = new Set<string>();
	for (const raw of input) {
		const clean = raw.trim();
		if (!clean) continue;
		if (!SAFE_ID_REGEX.test(clean)) throw new Error(`Invalid resource identifier: ${clean.slice(0, 60)}`);
		dedup.add(clean);
		if (dedup.size >= 1000) break;
	}
	return [...dedup];
}

const authCache = new Map<string, { mtimeMs: number; size: number; value: StoredAuth }>();
const userDirCache = new Map<string, { mtimeMs: number; size: number; value: UserDirectory }>();
function cloneStoredUser(user: StoredUser): StoredUser {
	return {
		...user,
		permissions: [...user.permissions],
		assignedSystemIds: [...user.assignedSystemIds],
		assignedComponentIds: [...user.assignedComponentIds],
		componentScopedSystemIds: [...(user.componentScopedSystemIds ?? [])],
	};
}

export function readStoredAuth(dataDir: string): StoredAuth | null {
	const path = authPath(dataDir);
	let st: ReturnType<typeof statSync>;
	try {
		st = statSync(path);
	} catch {
		authCache.delete(path);
		return null;
	}
	const cached = authCache.get(path);
	if (cached && cached.mtimeMs === st.mtimeMs && cached.size === st.size) {
		return { ...cached.value };
	}
	const parsed: unknown = JSON.parse(readFileSync(path, "utf8"));
	if (
		typeof parsed !== "object" ||
		parsed === null ||
		!("version" in parsed) ||
		parsed.version !== 1 ||
		!("username" in parsed) ||
		typeof parsed.username !== "string" ||
		!("salt" in parsed) ||
		typeof parsed.salt !== "string" ||
		!/^[a-f0-9]{32}$/.test(parsed.salt) ||
		!("hash" in parsed) ||
		typeof parsed.hash !== "string" ||
		!/^[a-f0-9]{128}$/.test(parsed.hash) ||
		!("secret" in parsed) ||
		typeof parsed.secret !== "string" ||
		!/^[a-f0-9]{64}$/.test(parsed.secret) ||
		!("createdAt" in parsed) ||
		typeof parsed.createdAt !== "number"
	)
		throw new Error("Invalid administrator credential file");
	if (process.platform !== "win32" && (st.mode & 0o777) !== 0o600) chmodSync(path, 0o600);
	const value = parsed as StoredAuth;
	authCache.set(path, { mtimeMs: st.mtimeMs, size: st.size, value });
	return { ...value };
}
export function createAuth(dataDir: string, username: string, password: string): StoredAuth {
	if (!/^[A-Za-z0-9_.-]{1,40}$/.test(username) || password.length < 12 || password.length > 256)
		throw new Error("Invalid administrator credentials");
	const auth: StoredAuth = {
		version: 1,
		username,
		salt: randomBytes(16).toString("hex"),
		hash: "",
		secret: randomBytes(32).toString("hex"),
		createdAt: Date.now(),
	};
	auth.hash = hashPassword(password, auth.salt);
	const path = authPath(dataDir);
	authCache.delete(path);
	writeFileSync(path, `${JSON.stringify(auth)}\n`, { flag: "wx", mode: 0o600 });
	return auth;
}
export function verifyLogin(auth: StoredAuth, username: string, password: string): boolean {
	const correctPassword = equal(hashPassword(password, auth.salt), auth.hash);
	return equal(username, auth.username) && correctPassword;
}
function sessionMac(auth: StoredAuth, issued: number, expiry: number): string {
	return createHmac("sha256", Buffer.from(auth.secret, "hex"))
		.update(`SESSION|${auth.username}|${issued}|${expiry}`)
		.digest("base64url");
}
export function issueSession(auth: StoredAuth, now = Date.now()): string {
	const expiry = now + SESSION_TTL_MS;
	return `${now}.${expiry}.${sessionMac(auth, now, expiry)}`;
}
export function verifySession(auth: StoredAuth, value: string | undefined, now = Date.now()): boolean {
	if (!value) return false;
	const [issuedText, expiryText, offered, extra] = value.split(".");
	if (!issuedText || !expiryText || !offered || extra !== undefined) return false;
	const issued = Number(issuedText);
	const expiry = Number(expiryText);
	if (
		!Number.isSafeInteger(issued) ||
		!Number.isSafeInteger(expiry) ||
		issued > now ||
		now >= expiry ||
		expiry - issued !== SESSION_TTL_MS
	)
		return false;
	return equal(offered, sessionMac(auth, issued, expiry));
}
export function revokeSessions(dataDir: string, auth: StoredAuth): StoredAuth {
	const updated = { ...auth, secret: randomBytes(32).toString("hex") };
	const path = authPath(dataDir);
	authCache.delete(path);
	writeFileSync(path, `${JSON.stringify(updated)}\n`, { mode: 0o600 });
	return updated;
}

export function readUserDirectory(dataDir: string): UserDirectory {
	const path = usersPath(dataDir);
	let st: ReturnType<typeof statSync>;
	try {
		st = statSync(path);
	} catch {
		userDirCache.delete(path);
		return { version: 1, users: [], retiredUsernames: [] };
	}
	const cached = userDirCache.get(path);
	if (cached && cached.mtimeMs === st.mtimeMs && cached.size === st.size) {
		return {
			version: 1,
			users: cached.value.users.map(cloneStoredUser),
			retiredUsernames: [...cached.value.retiredUsernames],
		};
	}
	const parsed: unknown = JSON.parse(readFileSync(path, "utf8"));
	if (
		typeof parsed !== "object" ||
		parsed === null ||
		!("version" in parsed) ||
		parsed.version !== 1 ||
		!("users" in parsed) ||
		!Array.isArray(parsed.users)
	)
		throw new Error("Invalid user directory file");
	const retiredRaw = "retiredUsernames" in parsed ? parsed.retiredUsernames : [];
	if (
		!Array.isArray(retiredRaw) ||
		!retiredRaw.every((name): name is string => typeof name === "string" && /^[A-Za-z0-9_.-]{1,40}$/.test(name))
	)
		throw new Error("Invalid retired usernames in user directory file");
	const retiredUsernames = [...new Set(retiredRaw.map((name) => name.toLowerCase()))];
	const users: StoredUser[] = [];
	for (const entry of parsed.users) {
		if (
			typeof entry !== "object" ||
			entry === null ||
			typeof entry.id !== "string" ||
			typeof entry.username !== "string" ||
			typeof entry.displayName !== "string" ||
			(entry.role !== "admin" && entry.role !== "user") ||
			!Array.isArray(entry.permissions) ||
			typeof entry.enabled !== "boolean" ||
			typeof entry.salt !== "string" ||
			!/^[a-f0-9]{32}$/.test(entry.salt) ||
			typeof entry.hash !== "string" ||
			!/^[a-f0-9]{128}$/.test(entry.hash) ||
			typeof entry.secret !== "string" ||
			!/^[a-f0-9]{64}$/.test(entry.secret) ||
			typeof entry.createdAt !== "number" ||
			typeof entry.updatedAt !== "number" ||
			typeof entry.createdBy !== "string"
		)
			throw new Error("Invalid stored user record");
		users.push({
			...entry,
			permissions: normalizePermissions(entry.role, entry.permissions),
			assignedSystemIds: Array.isArray(entry.assignedSystemIds)
				? normalizeIdList(
						entry.assignedSystemIds.filter((value: unknown): value is string => typeof value === "string"),
					)
				: [],
			assignedComponentIds: Array.isArray(entry.assignedComponentIds)
				? normalizeIdList(
						entry.assignedComponentIds.filter((value: unknown): value is string => typeof value === "string"),
					)
				: [],
			componentScopedSystemIds: Array.isArray(entry.componentScopedSystemIds)
				? normalizeIdList(
						entry.componentScopedSystemIds.filter((value: unknown): value is string => typeof value === "string"),
					)
				: [],
		});
	}
	if (process.platform !== "win32" && (st.mode & 0o777) !== 0o600) chmodSync(path, 0o600);
	const directory: UserDirectory = { version: 1, users, retiredUsernames };
	userDirCache.set(path, { mtimeMs: st.mtimeMs, size: st.size, value: directory });
	return { version: 1, users: users.map(cloneStoredUser), retiredUsernames: [...retiredUsernames] };
}

export function getAdminUsernames(dataDir: string, primary?: StoredAuth | null): Set<string> {
	const admins = new Set<string>();
	const storedPrimary = primary ?? readStoredAuth(dataDir);
	if (storedPrimary?.username) admins.add(storedPrimary.username);
	for (const user of readUserDirectory(dataDir).users) {
		if (user.role === "admin") admins.add(user.username);
	}
	return admins;
}

function saveUserDirectory(dataDir: string, directory: UserDirectory): void {
	const path = usersPath(dataDir);
	writePrivateJsonAtomic(path, directory);
	userDirCache.delete(path);
}

export function primaryAdminPrincipal(auth: StoredAuth): AuthPrincipal {
	return {
		id: "primary-admin",
		username: auth.username,
		displayName: `${auth.username}（主管理员）`,
		role: "admin",
		permissions: [...allPermissions],
		assignedSystemIds: [],
		assignedComponentIds: [],
		componentScopedSystemIds: [],
		isPrimaryAdmin: true,
	};
}

function userPrincipal(user: StoredUser): AuthPrincipal {
	return {
		id: user.id,
		username: user.username,
		displayName: user.displayName || user.username,
		role: user.role,
		permissions: user.role === "admin" ? [...allPermissions] : [...user.permissions],
		assignedSystemIds: user.role === "admin" ? [] : [...user.assignedSystemIds],
		assignedComponentIds: user.role === "admin" ? [] : [...user.assignedComponentIds],
		componentScopedSystemIds: user.role === "admin" ? [] : [...(user.componentScopedSystemIds ?? [])],
		isPrimaryAdmin: false,
	};
}

export function toUserView(user: StoredUser): UserView {
	return {
		id: user.id,
		username: user.username,
		displayName: user.displayName,
		role: user.role,
		permissions: user.role === "admin" ? [...allPermissions] : [...user.permissions],
		assignedSystemIds: user.role === "admin" ? [] : [...user.assignedSystemIds],
		assignedComponentIds: user.role === "admin" ? [] : [...user.assignedComponentIds],
		componentScopedSystemIds: user.role === "admin" ? [] : [...(user.componentScopedSystemIds ?? [])],
		enabled: user.enabled,
		isPrimaryAdmin: false,
		createdAt: user.createdAt,
		updatedAt: user.updatedAt,
		createdBy: user.createdBy,
	};
}

export function listConsoleUsers(dataDir: string, auth: StoredAuth): UserView[] {
	const primary: UserView = {
		id: "primary-admin",
		username: auth.username,
		displayName: `${auth.username}（主管理员）`,
		role: "admin",
		permissions: [...allPermissions],
		assignedSystemIds: [],
		assignedComponentIds: [],
		componentScopedSystemIds: [],
		enabled: true,
		isPrimaryAdmin: true,
		createdAt: auth.createdAt,
		updatedAt: auth.createdAt,
		createdBy: "system",
	};
	const extra = readUserDirectory(dataDir).users.map(toUserView);
	return [primary, ...extra];
}

export function createConsoleUser(
	dataDir: string,
	auth: StoredAuth,
	input: {
		username: string;
		password: string;
		displayName?: string;
		role: UserRole;
		permissions?: readonly string[];
		assignedSystemIds?: readonly string[];
		assignedComponentIds?: readonly string[];
		enabled?: boolean;
		createdBy: string;
	},
): UserView {
	const username = input.username.trim();
	if (!/^[A-Za-z0-9_.-]{1,40}$/.test(username)) throw new Error("用户名仅允许 1–40 位字母、数字、下划线、点或连字符");
	if (input.password.length < 12 || input.password.length > 256) throw new Error("口令长度须在 12–256 位之间");
	const directory = readUserDirectory(dataDir);
	if (
		username.toLowerCase() === auth.username.toLowerCase() ||
		directory.users.some((u) => u.username.toLowerCase() === username.toLowerCase()) ||
		directory.retiredUsernames.includes(username.toLowerCase())
	)
		throw new Error("用户名已存在或已停用，不可复用");
	const now = Date.now();
	const salt = randomBytes(16).toString("hex");
	const user: StoredUser = {
		id: randomUUID(),
		username,
		displayName: input.displayName?.trim().slice(0, 80) || username,
		role: input.role,
		permissions: normalizePermissions(input.role, input.permissions ?? []),
		assignedSystemIds: input.role === "admin" ? [] : normalizeIdList(input.assignedSystemIds),
		assignedComponentIds: input.role === "admin" ? [] : normalizeIdList(input.assignedComponentIds),
		enabled: input.enabled ?? true,
		salt,
		hash: hashPassword(input.password, salt),
		secret: randomBytes(32).toString("hex"),
		createdAt: now,
		updatedAt: now,
		createdBy: input.createdBy,
	};
	directory.users.push(user);
	saveUserDirectory(dataDir, directory);
	return toUserView(user);
}

export function updateConsoleUser(
	dataDir: string,
	userId: string,
	patch: {
		displayName?: string;
		role?: UserRole;
		permissions?: readonly string[];
		assignedSystemIds?: readonly string[];
		assignedComponentIds?: readonly string[];
		componentScopedSystemIds?: readonly string[];
		enabled?: boolean;
		password?: string;
	},
	actorId?: string,
): UserView {
	if (userId === "primary-admin") throw new Error("主管理员不可在此处修改权限或停用");
	if (actorId && actorId === userId) {
		if (patch.enabled === false) throw new Error("不允许停用当前登录账号");
		if (patch.role === "user") throw new Error("不允许降级当前登录的管理员账号");
	}
	const directory = readUserDirectory(dataDir);
	const index = directory.users.findIndex((u) => u.id === userId);
	if (index < 0) throw new Error("用户不存在");
	const current = directory.users[index];
	if (!current) throw new Error("用户不存在");
	const nextRole = patch.role ?? current.role;
	// A role downgrade must not silently retain the administrator's full permission set.
	const requestedPermissions =
		patch.permissions ?? (current.role === "admin" && nextRole === "user" ? [] : current.permissions);
	const nextPermissions = normalizePermissions(nextRole, requestedPermissions);
	const nextAssignedSystems =
		nextRole === "admin"
			? []
			: patch.assignedSystemIds !== undefined
				? normalizeIdList(patch.assignedSystemIds)
				: current.assignedSystemIds;
	const nextAssignedComponents =
		nextRole === "admin"
			? []
			: patch.assignedComponentIds !== undefined
				? normalizeIdList(patch.assignedComponentIds)
				: current.assignedComponentIds;
	const nextComponentScopedSystems =
		nextRole === "admin"
			? []
			: patch.componentScopedSystemIds !== undefined
				? normalizeIdList(patch.componentScopedSystemIds).filter((sid) => nextAssignedSystems.includes(sid))
				: (current.componentScopedSystemIds ?? []).filter((sid) => nextAssignedSystems.includes(sid));
	let nextSalt = current.salt;
	let nextHash = current.hash;
	let nextSecret = current.secret;
	if (patch.password !== undefined) {
		if (patch.password.length < 12 || patch.password.length > 256) throw new Error("新口令长度须在 12–256 位之间");
		nextSalt = randomBytes(16).toString("hex");
		nextHash = hashPassword(patch.password, nextSalt);
		nextSecret = randomBytes(32).toString("hex");
	} else if (patch.enabled === false || (current.role === "admin" && nextRole !== "admin")) {
		nextSecret = randomBytes(32).toString("hex");
	}
	const updated: StoredUser = {
		...current,
		displayName:
			patch.displayName !== undefined ? patch.displayName.trim().slice(0, 80) || current.username : current.displayName,
		role: nextRole,
		permissions: nextPermissions,
		assignedSystemIds: nextAssignedSystems,
		assignedComponentIds: nextAssignedComponents,
		componentScopedSystemIds: nextComponentScopedSystems,
		enabled: patch.enabled ?? current.enabled,
		salt: nextSalt,
		hash: nextHash,
		secret: nextSecret,
		updatedAt: Date.now(),
	};
	directory.users[index] = updated;
	saveUserDirectory(dataDir, directory);
	return toUserView(updated);
}

/** Auto-grant newly created system visibility to the normal user who created it. */
export function grantSystemAccessToUser(dataDir: string, userId: string, systemId: string): void {
	if (userId === "primary-admin") return;
	const directory = readUserDirectory(dataDir);
	const index = directory.users.findIndex((u) => u.id === userId);
	if (index < 0) return;
	const current = directory.users[index];
	if (!current || current.role === "admin") return;
	if (current.assignedSystemIds.includes(systemId)) return;
	directory.users[index] = {
		...current,
		assignedSystemIds: normalizeIdList([...current.assignedSystemIds, systemId]),
		updatedAt: Date.now(),
	};
	saveUserDirectory(dataDir, directory);
}

/** Update which normal users (and optional subset of components) are assigned to a given system. */
export function updateSystemAssignments(
	dataDir: string,
	systemId: string,
	systemComponentIds: readonly string[],
	assignments: ReadonlyArray<{ userId: string; componentIds?: readonly string[] }>,
): UserView[] {
	const directory = readUserDirectory(dataDir);
	const componentSet = new Set(systemComponentIds);
	const assignmentMap = new Map(
		assignments.map((entry) => [
			entry.userId,
			normalizeIdList(entry.componentIds).filter((cid) => componentSet.has(cid)),
		]),
	);
	const now = Date.now();
	directory.users = directory.users.map((user) => {
		if (user.role === "admin") return user;
		const otherComponents = user.assignedComponentIds.filter((cid) => !componentSet.has(cid));
		const otherScopedSystems = (user.componentScopedSystemIds ?? []).filter((sid) => sid !== systemId);
		if (assignmentMap.has(user.id)) {
			const nextSystems = user.assignedSystemIds.includes(systemId)
				? user.assignedSystemIds
				: normalizeIdList([...user.assignedSystemIds, systemId]);
			const selectedForSystem = assignmentMap.get(user.id) ?? [];
			return {
				...user,
				assignedSystemIds: nextSystems,
				assignedComponentIds: normalizeIdList([...otherComponents, ...selectedForSystem]),
				componentScopedSystemIds:
					selectedForSystem.length > 0 ? normalizeIdList([...otherScopedSystems, systemId]) : otherScopedSystems,
				updatedAt: now,
			};
		}
		if (
			!user.assignedSystemIds.includes(systemId) &&
			otherComponents.length === user.assignedComponentIds.length &&
			otherScopedSystems.length === (user.componentScopedSystemIds ?? []).length
		) {
			return user;
		}
		return {
			...user,
			assignedSystemIds: user.assignedSystemIds.filter((id) => id !== systemId),
			assignedComponentIds: otherComponents,
			componentScopedSystemIds: otherScopedSystems,
			updatedAt: now,
		};
	});
	saveUserDirectory(dataDir, directory);
	return directory.users.filter((u) => u.role === "user").map(toUserView);
}

/** Keep component-scoped users restricted after a component is deleted so they never fall back to full-system access. */
export function pruneDeletedComponentFromUsers(dataDir: string, componentId: string, systemId: string): string[] {
	const directory = readUserDirectory(dataDir);
	const affected: string[] = [];
	const now = Date.now();
	directory.users = directory.users.map((user) => {
		if (user.role === "admin" || !user.assignedComponentIds.includes(componentId)) return user;
		affected.push(user.id);
		const remaining = user.assignedComponentIds.filter((cid) => cid !== componentId);
		const scopedSystems = normalizeIdList([...(user.componentScopedSystemIds ?? []), systemId]);
		return {
			...user,
			assignedComponentIds: remaining,
			componentScopedSystemIds: scopedSystems,
			updatedAt: now,
		};
	});
	if (affected.length > 0) saveUserDirectory(dataDir, directory);
	return affected;
}

export function deleteConsoleUser(dataDir: string, userId: string, actorUsername: string): boolean {
	if (userId === "primary-admin") throw new Error("主管理员账号不可删除");
	const directory = readUserDirectory(dataDir);
	const target = directory.users.find((u) => u.id === userId);
	if (!target) return false;
	if (target.username === actorUsername) throw new Error("不能删除当前正在登录的账号");
	directory.users = directory.users.filter((u) => u.id !== userId);
	directory.retiredUsernames.push(target.username.toLowerCase());
	saveUserDirectory(dataDir, directory);
	return true;
}

function userSessionMac(user: StoredUser, issued: number, expiry: number): string {
	return createHmac("sha256", Buffer.from(user.secret, "hex"))
		.update(`USER_SESSION|${user.id}|${user.username}|${issued}|${expiry}`)
		.digest("base64url");
}

export function issueUserSession(user: StoredUser, now = Date.now()): string {
	const expiry = now + SESSION_TTL_MS;
	return `u.${user.id}.${now}.${expiry}.${userSessionMac(user, now, expiry)}`;
}

export function authenticateConsoleCredentials(
	dataDir: string,
	auth: StoredAuth | null,
	username: string,
	password: string,
): { principal: AuthPrincipal; sessionToken: string } | null {
	if (!auth || username.length === 0 || username.length > 128 || password.length === 0 || password.length > 256) {
		return null;
	}
	if (equal(username, auth.username)) {
		const validPassword = equal(hashPassword(password, auth.salt), auth.hash);
		return validPassword ? { principal: primaryAdminPrincipal(auth), sessionToken: issueSession(auth) } : null;
	}
	const directory = readUserDirectory(dataDir);
	let matched: StoredUser | null = null;
	for (const user of directory.users) {
		if (equal(username, user.username)) matched = user;
	}
	if (matched) {
		const validPassword = equal(hashPassword(password, matched.salt), matched.hash);
		if (!validPassword || !matched.enabled) return null;
		return { principal: userPrincipal(matched), sessionToken: issueUserSession(matched) };
	}
	// Constant-time work factor so unknown usernames do not expose a timing side-channel.
	hashPassword(password, auth.salt);
	return null;
}

export function resolveSessionPrincipal(
	dataDir: string,
	auth: StoredAuth | null,
	headers: IncomingHttpHeaders,
	now = Date.now(),
): AuthPrincipal | null {
	if (!auth) return null;
	const token = parseCookies(headers)[SESSION_COOKIE];
	if (!token) return null;
	if (verifySession(auth, token, now)) return primaryAdminPrincipal(auth);
	const parts = token.split(".");
	if (parts.length !== 5 || parts[0] !== "u") return null;
	const [, userId, issuedText, expiryText, offered] = parts;
	if (!userId || !issuedText || !expiryText || !offered) return null;
	const issued = Number(issuedText);
	const expiry = Number(expiryText);
	if (
		!Number.isSafeInteger(issued) ||
		!Number.isSafeInteger(expiry) ||
		issued > now ||
		now >= expiry ||
		expiry - issued !== SESSION_TTL_MS
	)
		return null;
	const user = readUserDirectory(dataDir).users.find((entry) => entry.id === userId);
	if (!user || !user.enabled) return null;
	if (!equal(offered, userSessionMac(user, issued, expiry))) return null;
	return userPrincipal(user);
}

export function revokeUserSession(dataDir: string, userId: string): void {
	const directory = readUserDirectory(dataDir);
	const index = directory.users.findIndex((u) => u.id === userId);
	if (index < 0) return;
	const current = directory.users[index];
	if (!current) return;
	directory.users[index] = { ...current, secret: randomBytes(32).toString("hex"), updatedAt: Date.now() };
	saveUserDirectory(dataDir, directory);
}

export function hasPermission(principal: AuthPrincipal, permission: UserPermission): boolean {
	return principal.role === "admin" || principal.permissions.includes(permission);
}

export function hasAnyPermission(principal: AuthPrincipal, permissions: readonly UserPermission[]): boolean {
	return principal.role === "admin" || permissions.some((p) => principal.permissions.includes(p));
}

export function parseCookies(headers: IncomingHttpHeaders): Record<string, string> {
	const found: Record<string, string> = {};
	for (const part of (headers.cookie ?? "").split(";")) {
		const position = part.indexOf("=");
		if (position > 0) found[part.slice(0, position).trim()] = part.slice(position + 1).trim();
	}
	return found;
}
export function hasSession(auth: StoredAuth | null, headers: IncomingHttpHeaders): boolean {
	return auth !== null && verifySession(auth, parseCookies(headers)[SESSION_COOKIE]);
}
export function sessionCookie(value: string, tls: boolean): string {
	return `${SESSION_COOKIE}=${value}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${Math.floor(SESSION_TTL_MS / 1000)}${tls ? "; Secure" : ""}`;
}
export function clearSessionCookie(tls: boolean): string {
	return `${SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0${tls ? "; Secure" : ""}`;
}
function gateMac(token: string): string {
	return createHmac("sha256", token).update("sentinel-inspect-gate").digest("base64url");
}
export function gateCookie(token: string, tls: boolean): string {
	return `${GATE_COOKIE}=${gateMac(token)}; Path=/; HttpOnly; SameSite=Lax; Max-Age=2592000${tls ? "; Secure" : ""}`;
}
export function hasGate(token: string | null, headers: IncomingHttpHeaders): boolean {
	if (token === null) return true;
	return equal(parseCookies(headers)[GATE_COOKIE] ?? "", gateMac(token));
}
export function isGateExempt(pathname: string): boolean {
	return (
		pathname === "/ws/agent" ||
		pathname.startsWith("/api/agents/v1/") ||
		/^\/fill\/[A-Za-z0-9_-]{16,128}\/?$/.test(pathname) ||
		/^\/api\/fill\/[A-Za-z0-9_-]{16,128}(?:\/(?:evidence(?:\/[0-9a-f-]{36})?|dispute))?$/.test(pathname)
	);
}

export function createRateLimiter(maxAttempts = 5, lockMs = 30_000, maxKeys = 10_000) {
	const attempts = new Map<string, { count: number; lockedUntil: number }>();
	return {
		blocked(key: string, now = Date.now()): boolean {
			const entry = attempts.get(key);
			if (!entry) return false;
			if (entry.lockedUntil > now) return true;
			if (entry.lockedUntil > 0 && entry.lockedUntil <= now) attempts.delete(key);
			return false;
		},
		failure(key: string, now = Date.now()): void {
			if (!attempts.has(key) && attempts.size >= maxKeys) {
				for (const [existingKey, item] of attempts) {
					if (item.lockedUntil <= now) attempts.delete(existingKey);
					if (attempts.size < maxKeys) break;
				}
				if (attempts.size >= maxKeys) {
					const oldest = attempts.keys().next().value;
					if (oldest !== undefined) attempts.delete(oldest);
				}
			}
			const entry = attempts.get(key) ?? { count: 0, lockedUntil: 0 };
			entry.count += 1;
			if (entry.count >= maxAttempts) {
				entry.lockedUntil = now + lockMs;
				entry.count = 0;
			}
			attempts.set(key, entry);
		},
		success(key: string): void {
			attempts.delete(key);
		},
	};
}

export function createLoginLimiter() {
	return createRateLimiter(5, 30_000);
}
