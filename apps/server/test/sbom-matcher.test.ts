import { randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { createAgentStore } from "../src/agent-store.js";
import {
	compareComponentVersion,
	componentMatchConfidence,
	createLlmSemanticMatcher,
	importSbomDocument,
	ingestAgentSbom,
	matchCampaign,
	satisfiesVersion,
} from "../src/agents/sbom-matcher.js";
import { openDatabase } from "../src/db.js";
import { createInspectionStore } from "../src/inspection-store.js";
import { createInventoryStore } from "../src/inventory-store.js";

const cycloneDx = readFileSync(new URL("./fixtures/step4-sbom-cdx.json", import.meta.url), "utf8");
const time = 1_735_000_000_000;

function fixture() {
	const db = openDatabase(":memory:");
	const inventory = createInventoryStore(db);
	const inspection = createInspectionStore(db);
	inspection.campaigns.create({
		id: "campaign",
		notice_id: null,
		title: "Affected products",
		risk_type: "vulnerability",
		scope_summary: "Inspect middleware",
		deadline_at: time + 86_400_000,
		status: "draft",
		created_by: "admin",
		created_at: time,
		updated_at: time,
	});
	return { db, inventory, inspection };
}

describe("SBOM import and impact matching", () => {
	it("imports CycloneDX and SPDX JSON idempotently with system isolation", () => {
		const { db, inventory } = fixture();
		try {
			inventory.createSystem({ id: "sys-a", code: "A", name: "System A" });
			inventory.createSystem({ id: "sys-b", code: "B", name: "System B" });
			const imported = importSbomDocument(inventory, "sys-a", cycloneDx);
			expect(imported).toHaveLength(2);
			const importedAt = imported.map((item) => item.collectedAt);
			expect(imported[0]).toMatchObject({
				name: "tomcat",
				version: "9.0.84",
				ecosystem: "maven",
				source: "import_cdx",
			});
			const repeatedImport = importSbomDocument(inventory, "sys-a", cycloneDx);
			expect(repeatedImport.map((item) => item.id)).toEqual(imported.map((item) => item.id));
			expect(repeatedImport.map((item) => item.collectedAt)).toEqual(importedAt);
			const spdx = {
				spdxVersion: "SPDX-2.3",
				packages: [
					{
						name: "openssl",
						versionInfo: "1:1.1.1k-1",
						externalRefs: [
							{ referenceType: "purl", referenceLocator: "pkg:rpm/openssl@1%3A1.1.1k-1" },
							{ referenceType: "cpe23Type", referenceLocator: "cpe:2.3:a:openssl:openssl:1.1.1k:*:*:*:*:*:*:*" },
						],
					},
				],
			};
			expect(importSbomDocument(inventory, "sys-b", spdx)).toMatchObject([
				{ name: "openssl", ecosystem: "rpm", source: "import_spdx" },
			]);
			expect(inventory.listComponents("sys-a")).toHaveLength(2);
			expect(inventory.listComponents("sys-b")).toHaveLength(1);
			expect(() => importSbomDocument(inventory, "missing", cycloneDx)).toThrow(/system not found/i);
			expect(() =>
				importSbomDocument(inventory, "sys-a", { bomFormat: "CycloneDX", components: [{ version: "1" }] }),
			).toThrow(/CycloneDX or SPDX/);
		} finally {
			db.close();
		}
	});

	it("compares SemVer, Debian and RPM versions conservatively", () => {
		expect(compareComponentVersion("npm", "1.2.3-beta.1", "1.2.3")).toBeLessThan(0);
		expect(compareComponentVersion("deb", "1:2.3-1", "2.3-9")).toBeGreaterThan(0);
		expect(compareComponentVersion("deb", "1.0~rc1", "1.0")).toBeLessThan(0);
		expect(compareComponentVersion("rpm", "1.2-3", "1.2-2")).toBeGreaterThan(0);
		expect(satisfiesVersion("npm", "2.0.0", ">=1.0.0 <3.0.0")).toBe(true);
		expect(satisfiesVersion("deb", "1:2.3-1", ">=1:2.3-1 <1:2.4-0")).toBe(true);
		expect(satisfiesVersion("npm", "2.0.0", "^1.0.0")).toBeNull();
		const component = {
			name: "tomcat",
			version: "9.0.84",
			ecosystem: "maven",
			purl: "pkg:maven/org.apache.tomcat/tomcat@9.0.84",
			cpe: "",
		};
		expect(componentMatchConfidence(component, { name: "Tomcat", purl: component.purl })).toBe(1);
		expect(componentMatchConfidence(component, { name: "tomcat", versionConstraint: ">=9.0.85" })).toBeNull();
		expect(componentMatchConfidence(component, { name: "tomcat", versionConstraint: "^9" })).toBeNull();
		expect(
			componentMatchConfidence(
				{ name: "openssl", version: "1:1.1.1k-1", ecosystem: "rpm", purl: "pkg:rpm/openssl@1%3A1.1.1k-1", cpe: "" },
				{ name: "openssl", purl: "pkg:rpm/openssl@1%3A1.1.1k-1" },
			),
		).toBe(1);
	});

	it("persists deterministic component evidence and respects human decisions", async () => {
		const { db, inventory, inspection } = fixture();
		try {
			inventory.createSystem({ id: "sys-a", code: "A", name: "System A" });
			inventory.createSystem({ id: "sys-b", code: "B", name: "System B", techStack: ["tomcat/9.0.84"] });
			importSbomDocument(inventory, "sys-a", cycloneDx);
			const options = {
				campaignId: "campaign",
				products: [{ name: "tomcat", versionConstraint: "<9.0.85" }],
				scopeDescription: "Affected Tomcat versions",
				inventory,
				inspection,
			};
			const rows = await matchCampaign(options);
			expect(rows).toHaveLength(2);
			expect(rows.every((row) => row.match_mode === "deterministic_sbom" && row.confidence >= 0.9)).toBe(true);
			const sbom = rows.find((row) => row.system_id === "sys-a");
			expect(JSON.parse(sbom?.matched_components ?? "[]")).toMatchObject([
				{ name: "tomcat", version: "9.0.84", source: "import_cdx", installPath: "", agentId: null },
			]);
			if (!sbom) throw new Error("Expected component match");
			inspection.impactMatches.update(sbom.id, { operator_decision: "excluded" });
			await matchCampaign(options);
			expect(inspection.impactMatches.get(sbom.id)?.operator_decision).toBe("excluded");
			expect(inspection.listImpactMatches("campaign")).toHaveLength(2);
		} finally {
			db.close();
		}
	});

	it("batches semantic candidates, bounds AI scores and rejects forged system IDs", async () => {
		const { db, inventory, inspection } = fixture();
		try {
			for (let i = 0; i < 23; i++) inventory.createSystem({ id: `sys-${i}`, code: `S${i}`, name: `System ${i}` });
			const batchSizes: number[] = [];
			const rows = await matchCampaign({
				campaignId: "campaign",
				products: [],
				scopeDescription: "Unversioned middleware",
				inventory,
				inspection,
				semantic: async (request) => {
					batchSizes.push(request.systems.length);
					return request.systems
						.slice(0, 1)
						.map((system) => ({ systemId: system.id, confidence: 0.65, reason: "Technology profile may be in scope" }));
				},
			});
			expect(batchSizes).toEqual([20, 3]);
			expect(rows).toHaveLength(2);
			expect(rows.every((row) => row.match_mode === "ai_semantic" && row.confidence === 0.65)).toBe(true);
			await expect(
				matchCampaign({
					campaignId: "campaign",
					products: [],
					scopeDescription: "Unversioned middleware",
					inventory,
					inspection,
					semantic: async () => [{ systemId: "forged", confidence: 0.85, reason: "forged" }],
				}),
			).rejects.toThrow(/候选范围/);
			expect(inspection.listImpactMatches("campaign")).toHaveLength(2);
			await expect(
				matchCampaign({
					campaignId: "campaign",
					products: [],
					scopeDescription: "Unversioned middleware",
					inventory,
					inspection,
					semantic: async (request) => [
						{ systemId: request.systems[0]?.id ?? "", confidence: 0.5, reason: "valid" },
						{ systemId: "forged", confidence: 0.5, reason: "invalid" },
					],
				}),
			).rejects.toThrow(/候选范围/);
			expect(inspection.listImpactMatches("campaign")).toHaveLength(2);
		} finally {
			db.close();
		}
	});
	it("rejects semantic match persistence after authorization changes while the private model is pending", async () => {
		const { db, inventory, inspection } = fixture();
		try {
			inventory.createSystem({ id: "sys-a", code: "A", name: "System A" });
			let resolveDecision = (): void => undefined;
			const decisionGate = new Promise<void>((done) => {
				resolveDecision = done;
			});
			let modelStarted = false;
			let authorized = true;
			const input = {
				campaignId: "campaign",
				products: [],
				scopeDescription: "Unversioned middleware",
				inventory,
				inspection,
				semantic: async () => {
					modelStarted = true;
					await decisionGate;
					return [{ systemId: "sys-a", confidence: 0.65, reason: "Private model decision" }];
				},
				authorizeSystem: (systemId: string) => {
					if (!authorized || systemId !== "sys-a") throw new Error("authorization revoked");
				},
			};
			const pending = matchCampaign(input);
			expect(modelStarted).toBe(true);
			authorized = false;
			resolveDecision();
			await expect(pending).rejects.toThrow("authorization revoked");
			expect(inspection.listImpactMatches("campaign")).toEqual([]);
		} finally {
			db.close();
		}
	});

	it("collects online Go agent SBOM only for its bound system", async () => {
		const { db, inventory } = fixture();
		try {
			inventory.createSystem({ id: "sys-a", code: "A", name: "System A" });
			inventory.createSystem({ id: "sys-b", code: "B", name: "System B" });
			const agents = createAgentStore(db, randomBytes(32));
			const token = agents.createToken({ label: "fixture", plainToken: "fixture-token" });
			agents.createAgent({
				id: "agent-a",
				hostname: "host-a",
				displayName: "host-a",
				osType: "linux",
				osDistro: "Kylin",
				osArch: "amd64",
				agentVersion: "1",
				tokenId: token.id,
				deviceSecret: Buffer.from("fixture-secret"),
			});
			inventory.createAsset({ systemId: "sys-a", agentId: "agent-a" });
			let sbomRows: Array<{
				Ecosystem: string;
				Name: string;
				Version: string;
				Architecture: string;
				InstallPath?: string;
			}> = [
				{ Ecosystem: "deb", Name: "openssl", Version: "1:3.0.11-1", Architecture: "arm64" },
				{ Ecosystem: "npm", Name: "react", Version: "19.3.0", Architecture: "" },
			];
			const gateway = {
				online: (id: string) => id === "agent-a",
				collectSbom: async () => ({
					ok: true as const,
					data: Buffer.from(JSON.stringify(sbomRows)),
				}),
			};
			await expect(ingestAgentSbom({ inventory, systemId: "sys-b", agentId: "agent-a", gateway })).rejects.toThrow(
				/not bound/,
			);
			const rows = await ingestAgentSbom({ inventory, systemId: "sys-a", agentId: "agent-a", gateway });
			expect(rows).toHaveLength(2);
			expect(rows[0]).toMatchObject({ ecosystem: "deb", source: "agent_deb", agentId: "agent-a" });
			const firstComponent = rows[0];
			if (!firstComponent) throw new Error("Expected first Agent component");
			inventory.updateComponent(firstComponent.id, { collectedAt: time });
			const collectionStartedAt = Date.now();
			const repeatedCollection = await ingestAgentSbom({ inventory, systemId: "sys-a", agentId: "agent-a", gateway });
			expect(repeatedCollection).toHaveLength(2);
			expect(repeatedCollection[0]?.id).toBe(firstComponent.id);
			expect(repeatedCollection[0]?.collectedAt).toBeGreaterThanOrEqual(collectionStartedAt);
			expect(repeatedCollection[0]?.collectedAt).toBeLessThanOrEqual(Date.now());
			expect(inventory.getComponent(firstComponent.id)?.collectedAt).toBe(repeatedCollection[0]?.collectedAt);
			expect(inventory.listComponents("sys-a")).toHaveLength(2);
			// Two installations of the same version remain independently attributable to their paths.
			sbomRows = [
				{ Ecosystem: "deb", Name: "openssl", Version: "1:3.0.11-1", Architecture: "arm64", InstallPath: "/opt/app-a" },
				{ Ecosystem: "deb", Name: "openssl", Version: "1:3.0.11-1", Architecture: "arm64", InstallPath: "/opt/app-b" },
				{ Ecosystem: "npm", Name: "react", Version: "19.3.0", Architecture: "" },
			];
			const separatePaths = await ingestAgentSbom({
				inventory,
				systemId: "sys-a",
				agentId: "agent-a",
				gateway,
				scopes: ["os_pkg"],
			});
			expect(separatePaths.map((row) => row.installPath).sort()).toEqual(["", "/opt/app-a", "/opt/app-b"]);
			expect(new Set(separatePaths.map((row) => row.id)).size).toBe(3);
			expect(inventory.listComponents("sys-a")).toHaveLength(3);
			const repeatedPaths = await ingestAgentSbom({
				inventory,
				systemId: "sys-a",
				agentId: "agent-a",
				gateway,
				scopes: ["os_pkg"],
			});
			expect(repeatedPaths.map((row) => row.id)).toEqual(separatePaths.map((row) => row.id));
			sbomRows = [{ Ecosystem: "deb", Name: "openssl", Version: "1:3.0.12-1", Architecture: "arm64" }];
			expect(
				await ingestAgentSbom({ inventory, systemId: "sys-a", agentId: "agent-a", gateway, scopes: ["os_pkg"] }),
			).toMatchObject([{ version: "1:3.0.12-1" }]);
			expect(
				inventory
					.listComponents("sys-a")
					.map((row) => row.version)
					.sort(),
			).toEqual(["19.3.0", "1:3.0.12-1"]);
			await expect(
				ingestAgentSbom({
					inventory,
					systemId: "sys-a",
					agentId: "agent-a",
					gateway: { ...gateway, online: () => false },
				}),
			).rejects.toThrow(/offline/);
		} finally {
			db.close();
		}
	});

	it("uses the matcher-role structured LLM with a bounded schema", async () => {
		let usedRole = "";
		const matcher = createLlmSemanticMatcher({
			complete: async (role, schema) => {
				usedRole = role;
				return schema.parse({ matches: [{ systemId: "sys-a", confidence: 0.6, reason: "Relevant description" }] });
			},
		});
		expect(
			await matcher({
				scopeDescription: "JVM middleware",
				systems: [{ id: "sys-a", name: "A", department: "D", techStack: [], portProcesses: [], topSbom: [] }],
			}),
		).toMatchObject([{ systemId: "sys-a" }]);
		expect(usedRole).toBe("matcher");
	});
});
