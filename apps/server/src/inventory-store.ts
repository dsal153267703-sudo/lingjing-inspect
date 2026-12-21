/** Typed inventory CRUD over the shared sentinel.db connection. */
import { randomUUID } from "node:crypto";
import type { DatabaseSync } from "node:sqlite";

export type Criticality = "core" | "important" | "normal";
export type SystemEnvironment = "prod" | "staging" | "test";
export type OwnerRole = "owner" | "primary" | "backup" | "sec_liaison";
export type ImChannel = "feishu" | "dingtalk" | "wecom" | "email";
export type AgentOs = "windows" | "linux" | "kylinos";
export type AgentArch = "amd64" | "arm64";

export interface BusinessSystem {
	id: string;
	code: string;
	name: string;
	department: string;
	criticality: Criticality;
	env: SystemEnvironment;
	techStack: string[];
	remark: string;
	createdAt: number;
	updatedAt: number;
}
export interface SystemOwner {
	id: string;
	systemId: string;
	name: string;
	role: OwnerRole;
	imChannel: ImChannel;
	imUserId: string;
	email: string;
	phone: string;
	createdAt: number;
}
export interface SystemAsset {
	id: string;
	systemId: string;
	agentId: string | null;
	hostIp: string;
	hostname: string;
	osType: AgentOs | "";
	osArch: AgentArch | "";
	createdAt: number;
}
export interface SbomComponent {
	id: string;
	systemId: string;
	agentId: string | null;
	source: string;
	ecosystem: string;
	name: string;
	version: string;
	purl: string;
	cpe: string;
	installPath: string;
	collectedAt: number;
}
export interface Page {
	limit?: number;
	offset?: number;
}

interface SystemRow {
	id: string;
	code: string;
	name: string;
	department: string;
	criticality: Criticality;
	env: SystemEnvironment;
	tech_stack: string;
	remark: string;
	created_at: number;
	updated_at: number;
}
interface OwnerRow {
	id: string;
	system_id: string;
	name: string;
	role: OwnerRole;
	im_channel: ImChannel;
	im_user_id: string;
	email: string;
	phone: string;
	created_at: number;
}
interface AssetRow {
	id: string;
	system_id: string;
	agent_id: string | null;
	host_ip: string;
	hostname: string;
	os_type: AgentOs | "";
	os_arch: AgentArch | "";
	created_at: number;
}
interface ComponentRow {
	id: string;
	system_id: string;
	agent_id: string | null;
	source: string;
	ecosystem: string;
	name: string;
	version: string;
	purl: string;
	cpe: string;
	install_path: string;
	collected_at: number;
}

function strings(raw: string): string[] {
	const value: unknown = JSON.parse(raw);
	if (!Array.isArray(value) || !value.every((item: unknown) => typeof item === "string")) {
		throw new Error("Invalid string-array JSON in inventory database");
	}
	return value as string[];
}
function page({ limit = 50, offset = 0 }: Page): [number, number] {
	if (!Number.isSafeInteger(limit) || limit < 1 || limit > 500 || !Number.isSafeInteger(offset) || offset < 0) {
		throw new RangeError("Invalid inventory page");
	}
	return [limit, offset];
}
function system(row: object): BusinessSystem {
	const value = row as SystemRow;
	return {
		id: value.id,
		code: value.code,
		name: value.name,
		department: value.department,
		criticality: value.criticality,
		env: value.env,
		techStack: strings(value.tech_stack),
		remark: value.remark,
		createdAt: value.created_at,
		updatedAt: value.updated_at,
	};
}
function owner(row: object): SystemOwner {
	const value = row as OwnerRow;
	return {
		id: value.id,
		systemId: value.system_id,
		name: value.name,
		role: value.role,
		imChannel: value.im_channel,
		imUserId: value.im_user_id,
		email: value.email,
		phone: value.phone,
		createdAt: value.created_at,
	};
}
function asset(row: object): SystemAsset {
	const value = row as AssetRow;
	return {
		id: value.id,
		systemId: value.system_id,
		agentId: value.agent_id,
		hostIp: value.host_ip,
		hostname: value.hostname,
		osType: value.os_type,
		osArch: value.os_arch,
		createdAt: value.created_at,
	};
}
function component(row: object): SbomComponent {
	const value = row as ComponentRow;
	return {
		id: value.id,
		systemId: value.system_id,
		agentId: value.agent_id,
		source: value.source,
		ecosystem: value.ecosystem,
		name: value.name,
		version: value.version,
		purl: value.purl,
		cpe: value.cpe,
		installPath: value.install_path,
		collectedAt: value.collected_at,
	};
}

export type NewSystem = Pick<BusinessSystem, "code" | "name"> &
	Partial<Pick<BusinessSystem, "id" | "department" | "criticality" | "env" | "techStack" | "remark">>;
export type NewOwner = Pick<SystemOwner, "systemId" | "name" | "imChannel" | "imUserId"> &
	Partial<Pick<SystemOwner, "id" | "role" | "email" | "phone">>;
export type NewAsset = Pick<SystemAsset, "systemId"> &
	Partial<Pick<SystemAsset, "id" | "agentId" | "hostIp" | "hostname" | "osType" | "osArch">>;
export type NewComponent = Pick<SbomComponent, "systemId" | "source" | "ecosystem" | "name" | "version"> &
	Partial<Pick<SbomComponent, "id" | "agentId" | "purl" | "cpe" | "installPath" | "collectedAt">>;

export function createInventoryStore(db: DatabaseSync) {
	const insertSystem = db.prepare(`INSERT INTO business_systems
    (id,code,name,department,criticality,env,tech_stack,remark,created_at,updated_at)
    VALUES (?,?,?,?,?,?,?,?,?,?)`);
	const getSystemStmt = db.prepare("SELECT * FROM business_systems WHERE id=?");
	const listSystemsStmt = db.prepare("SELECT * FROM business_systems ORDER BY created_at DESC,id LIMIT ? OFFSET ?");
	const updateSystemStmt = db.prepare(`UPDATE business_systems SET code=?,name=?,department=?,criticality=?,env=?,
    tech_stack=?,remark=?,updated_at=? WHERE id=?`);
	const deleteSystemStmt = db.prepare("DELETE FROM business_systems WHERE id=?");

	const insertOwner = db.prepare(`INSERT INTO system_owners
    (id,system_id,name,role,im_channel,im_user_id,email,phone,created_at) VALUES (?,?,?,?,?,?,?,?,?)`);
	const getOwnerStmt = db.prepare("SELECT * FROM system_owners WHERE id=?");
	const listOwnersStmt = db.prepare(
		"SELECT * FROM system_owners WHERE system_id=? ORDER BY created_at,id LIMIT ? OFFSET ?",
	);
	const updateOwnerStmt = db.prepare(`UPDATE system_owners SET system_id=?,name=?,role=?,im_channel=?,im_user_id=?,
    email=?,phone=? WHERE id=?`);
	const deleteOwnerStmt = db.prepare("DELETE FROM system_owners WHERE id=?");

	const insertAsset = db.prepare(`INSERT INTO system_assets
    (id,system_id,agent_id,host_ip,hostname,os_type,os_arch,created_at) VALUES (?,?,?,?,?,?,?,?)`);
	const getAssetStmt = db.prepare("SELECT * FROM system_assets WHERE id=?");
	const listAssetsStmt = db.prepare(
		"SELECT * FROM system_assets WHERE system_id=? ORDER BY created_at,id LIMIT ? OFFSET ?",
	);
	const updateAssetStmt = db.prepare(`UPDATE system_assets SET system_id=?,agent_id=?,host_ip=?,hostname=?,
    os_type=?,os_arch=? WHERE id=?`);
	const deleteAssetStmt = db.prepare("DELETE FROM system_assets WHERE id=?");

	const insertComponent = db.prepare(`INSERT INTO sbom_components
    (id,system_id,agent_id,source,ecosystem,name,version,purl,cpe,install_path,collected_at)
    VALUES (?,?,?,?,?,?,?,?,?,?,?)`);
	const getComponentStmt = db.prepare("SELECT * FROM sbom_components WHERE id=?");
	const listComponentsStmt = db.prepare(
		"SELECT * FROM sbom_components WHERE system_id=? ORDER BY collected_at DESC,id LIMIT ? OFFSET ?",
	);
	const byNameStmt = db.prepare(
		"SELECT * FROM sbom_components WHERE system_id=? AND name=? ORDER BY collected_at DESC,id LIMIT ? OFFSET ?",
	);
	const byPurlStmt = db.prepare(
		"SELECT * FROM sbom_components WHERE purl=? ORDER BY collected_at DESC,id LIMIT ? OFFSET ?",
	);
	const updateComponentStmt = db.prepare(`UPDATE sbom_components SET system_id=?,agent_id=?,source=?,ecosystem=?,
    name=?,version=?,purl=?,cpe=?,install_path=?,collected_at=? WHERE id=?`);
	const deleteComponentStmt = db.prepare("DELETE FROM sbom_components WHERE id=?");

	function getSystem(id: string): BusinessSystem | null {
		const row = getSystemStmt.get(id);
		return row ? system(row) : null;
	}
	function getOwner(id: string): SystemOwner | null {
		const row = getOwnerStmt.get(id);
		return row ? owner(row) : null;
	}
	function getAsset(id: string): SystemAsset | null {
		const row = getAssetStmt.get(id);
		return row ? asset(row) : null;
	}
	function getComponent(id: string): SbomComponent | null {
		const row = getComponentStmt.get(id);
		return row ? component(row) : null;
	}

	return {
		createSystem(input: NewSystem): BusinessSystem {
			const now = Date.now();
			const id = input.id ?? randomUUID();
			insertSystem.run(
				id,
				input.code,
				input.name,
				input.department ?? "",
				input.criticality ?? "normal",
				input.env ?? "prod",
				JSON.stringify(input.techStack ?? []),
				input.remark ?? "",
				now,
				now,
			);
			return getSystem(id) as BusinessSystem;
		},
		getSystem,
		listSystems(options: Page = {}): BusinessSystem[] {
			const [limit, offset] = page(options);
			return listSystemsStmt.all(limit, offset).map(system);
		},
		updateSystem(
			id: string,
			patch: Partial<Omit<BusinessSystem, "id" | "createdAt" | "updatedAt">>,
		): BusinessSystem | null {
			const current = getSystem(id);
			if (!current) return null;
			const next = { ...current, ...patch };
			updateSystemStmt.run(
				next.code,
				next.name,
				next.department,
				next.criticality,
				next.env,
				JSON.stringify(next.techStack),
				next.remark,
				Date.now(),
				id,
			);
			return getSystem(id);
		},
		deleteSystem(id: string): boolean {
			return deleteSystemStmt.run(id).changes > 0;
		},
		createOwner(input: NewOwner): SystemOwner {
			const id = input.id ?? randomUUID();
			insertOwner.run(
				id,
				input.systemId,
				input.name,
				input.role ?? "owner",
				input.imChannel,
				input.imUserId,
				input.email ?? "",
				input.phone ?? "",
				Date.now(),
			);
			return getOwner(id) as SystemOwner;
		},
		getOwner,
		listOwners(systemId: string, options: Page = {}): SystemOwner[] {
			const [limit, offset] = page(options);
			return listOwnersStmt.all(systemId, limit, offset).map(owner);
		},
		updateOwner(id: string, patch: Partial<Omit<SystemOwner, "id" | "createdAt">>): SystemOwner | null {
			const current = getOwner(id);
			if (!current) return null;
			const next = { ...current, ...patch };
			updateOwnerStmt.run(
				next.systemId,
				next.name,
				next.role,
				next.imChannel,
				next.imUserId,
				next.email,
				next.phone,
				id,
			);
			return getOwner(id);
		},
		deleteOwner(id: string): boolean {
			return deleteOwnerStmt.run(id).changes > 0;
		},
		createAsset(input: NewAsset): SystemAsset {
			const id = input.id ?? randomUUID();
			insertAsset.run(
				id,
				input.systemId,
				input.agentId ?? null,
				input.hostIp ?? "",
				input.hostname ?? "",
				input.osType ?? "",
				input.osArch ?? "",
				Date.now(),
			);
			return getAsset(id) as SystemAsset;
		},
		getAsset,
		listAssets(systemId: string, options: Page = {}): SystemAsset[] {
			const [limit, offset] = page(options);
			return listAssetsStmt.all(systemId, limit, offset).map(asset);
		},
		updateAsset(id: string, patch: Partial<Omit<SystemAsset, "id" | "createdAt">>): SystemAsset | null {
			const current = getAsset(id);
			if (!current) return null;
			const next = { ...current, ...patch };
			updateAssetStmt.run(next.systemId, next.agentId, next.hostIp, next.hostname, next.osType, next.osArch, id);
			return getAsset(id);
		},
		deleteAsset(id: string): boolean {
			return deleteAssetStmt.run(id).changes > 0;
		},
		createComponent(input: NewComponent): SbomComponent {
			const id = input.id ?? randomUUID();
			insertComponent.run(
				id,
				input.systemId,
				input.agentId ?? null,
				input.source,
				input.ecosystem,
				input.name,
				input.version,
				input.purl ?? "",
				input.cpe ?? "",
				input.installPath ?? "",
				input.collectedAt ?? Date.now(),
			);
			return getComponent(id) as SbomComponent;
		},
		getComponent,
		listComponents(systemId: string, options: Page = {}): SbomComponent[] {
			const [limit, offset] = page(options);
			return listComponentsStmt.all(systemId, limit, offset).map(component);
		},
		findComponentsByName(systemId: string, name: string, options: Page = {}): SbomComponent[] {
			const [limit, offset] = page(options);
			return byNameStmt.all(systemId, name, limit, offset).map(component);
		},
		findComponentsByPurl(purl: string, options: Page = {}): SbomComponent[] {
			const [limit, offset] = page(options);
			return byPurlStmt.all(purl, limit, offset).map(component);
		},
		updateComponent(id: string, patch: Partial<Omit<SbomComponent, "id">>): SbomComponent | null {
			const current = getComponent(id);
			if (!current) return null;
			const next = { ...current, ...patch };
			updateComponentStmt.run(
				next.systemId,
				next.agentId,
				next.source,
				next.ecosystem,
				next.name,
				next.version,
				next.purl,
				next.cpe,
				next.installPath,
				next.collectedAt,
				id,
			);
			return getComponent(id);
		},
		deleteComponent(id: string): boolean {
			return deleteComponentStmt.run(id).changes > 0;
		},
		transaction<T>(fn: () => T): T {
			const sp = `inv_${randomUUID().replace(/-/g, "")}`;
			db.exec(`SAVEPOINT ${sp}`);
			try {
				const result = fn();
				db.exec(`RELEASE SAVEPOINT ${sp}`);
				return result;
			} catch (error) {
				try {
					db.exec(`ROLLBACK TO SAVEPOINT ${sp}`);
					db.exec(`RELEASE SAVEPOINT ${sp}`);
				} catch {
					/* ignore secondary rollback error */
				}
				throw error;
			}
		},
	};
}
