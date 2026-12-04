import { mkdtempSync, rmSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { openDatabase } from "../src/db.js";

const directories: string[] = [];
afterEach(() => {
	for (const directory of directories.splice(0)) rmSync(directory, { recursive: true, force: true });
});

describe("single sentinel.db schema", () => {
	it("initializes all 18 tables, foreign keys, indexes and immutable-audit triggers", () => {
		const db = openDatabase(":memory:");
		try {
			const tables = db
				.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")
				.all()
				.map((row) => String(row.name));
			expect(tables).toEqual([
				"agent_audit_events",
				"agent_tokens",
				"business_systems",
				"campaign_dispatches",
				"check_agents",
				"check_rules",
				"checklist_items",
				"exit_authorizations",
				"impact_matches",
				"inspection_campaigns",
				"inspection_notices",
				"inspection_reports",
				"inspection_results",
				"remediation_logs",
				"remediation_tasks",
				"sbom_components",
				"system_assets",
				"system_owners",
			]);
			expect(db.prepare("PRAGMA foreign_keys").get()?.foreign_keys).toBe(1);
			const expectedForeignKeys: Record<string, string[]> = {
				agent_audit_events: [],
				agent_tokens: ["default_system_id:business_systems:SET NULL"],
				business_systems: [],
				campaign_dispatches: [
					"agent_id:check_agents:SET NULL",
					"campaign_id:inspection_campaigns:CASCADE",
					"owner_id:system_owners:SET NULL",
					"system_id:business_systems:CASCADE",
				],
				check_agents: ["token_id:agent_tokens:NO ACTION"],
				check_rules: [],
				checklist_items: ["campaign_id:inspection_campaigns:CASCADE", "mapped_rule_id:check_rules:SET NULL"],
				exit_authorizations: ["agent_id:check_agents:CASCADE"],
				impact_matches: ["campaign_id:inspection_campaigns:CASCADE", "system_id:business_systems:CASCADE"],
				inspection_campaigns: ["notice_id:inspection_notices:SET NULL"],
				inspection_notices: [],
				inspection_reports: ["campaign_id:inspection_campaigns:CASCADE"],
				inspection_results: [
					"campaign_id:inspection_campaigns:CASCADE",
					"checklist_item_id:checklist_items:CASCADE",
					"dispatch_id:campaign_dispatches:CASCADE",
					"system_id:business_systems:CASCADE",
				],
				remediation_logs: ["task_id:remediation_tasks:CASCADE"],
				remediation_tasks: [
					"campaign_id:inspection_campaigns:CASCADE",
					"owner_id:system_owners:SET NULL",
					"result_id:inspection_results:CASCADE",
					"system_id:business_systems:CASCADE",
				],
				sbom_components: ["agent_id:check_agents:SET NULL", "system_id:business_systems:CASCADE"],
				system_assets: ["agent_id:check_agents:SET NULL", "system_id:business_systems:CASCADE"],
				system_owners: ["system_id:business_systems:CASCADE"],
			};
			expect(Object.keys(expectedForeignKeys).sort()).toEqual(tables);
			for (const table of tables) {
				const actual = db
					.prepare(`PRAGMA foreign_key_list('${table}')`)
					.all()
					.map((row) => `${row.from}:${row.table}:${row.on_delete}`)
					.sort();
				expect(actual, `foreign keys of ${table}`).toEqual(expectedForeignKeys[table]?.sort());
			}
			const indexes = db
				.prepare("SELECT name FROM sqlite_master WHERE type='index'")
				.all()
				.map((row) => String(row.name));
			expect(indexes).toEqual(
				expect.arrayContaining([
					"idx_owners_sys",
					"idx_sys_assets_sys",
					"idx_sys_assets_agent",
					"idx_sbom_sys_name",
					"idx_sbom_purl",
					"idx_exit_auth_agent",
					"idx_audit_agent_time",
					"idx_checklist_cmp",
					"idx_impact_cmp",
					"idx_dispatch_cmp",
					"idx_results_triage",
					"idx_rem_due",
				]),
			);
			const triggers = db
				.prepare("SELECT name FROM sqlite_master WHERE type='trigger' ORDER BY name")
				.all()
				.map((row) => String(row.name));
			expect(triggers).toEqual(["trg_audit_no_delete", "trg_audit_no_update"]);
			expect(() =>
				db
					.prepare(
						"INSERT INTO system_owners (id,system_id,name,im_channel,im_user_id,created_at) VALUES ('o','missing','n','email','u',1)",
					)
					.run(),
			).toThrow(/FOREIGN KEY/);
		} finally {
			db.close();
		}
	});

	it("uses WAL on a file database and preserves schema across reopen", () => {
		// This test deliberately keeps its scratch database inside the I: workspace,
		// never in the host's default C: temporary directory.
		const workspace = dirname(fileURLToPath(import.meta.url));
		const directory = mkdtempSync(join(workspace, ".schema-"));
		directories.push(directory);
		const file = join(directory, "sentinel.db");
		const db = openDatabase(file);
		try {
			expect(db.prepare("PRAGMA journal_mode").get()?.journal_mode).toBe("wal");
			db.prepare(
				"INSERT INTO business_systems (id,code,name,created_at,updated_at) VALUES ('s','S','System',1,1)",
			).run();
		} finally {
			db.close();
		}
		const reopened = openDatabase(file);
		try {
			expect(reopened.prepare("SELECT COUNT(*) AS n FROM business_systems").get()?.n).toBe(1);
			expect(reopened.prepare("PRAGMA foreign_keys").get()?.foreign_keys).toBe(1);
		} finally {
			reopened.close();
		}
	});

	it("rejects audit mutation at the database layer, even with direct SQL", () => {
		const db = openDatabase(":memory:");
		try {
			db.prepare(`INSERT INTO agent_audit_events
        (id,agent_id,hostname,event_type,severity,detail_json,occurred_at,recorded_at)
        VALUES ('e','agent','host','abnormal_offline','critical','{}',1,1)`).run();
			expect(() => db.prepare("UPDATE agent_audit_events SET severity='info' WHERE id='e'").run()).toThrow(
				/append-only/,
			);
			expect(() => db.prepare("DELETE FROM agent_audit_events WHERE id='e'").run()).toThrow(/append-only/);
			expect(() =>
				db
					.prepare(`INSERT OR REPLACE INTO agent_audit_events
        (id,agent_id,hostname,event_type,severity,detail_json,occurred_at,recorded_at)
        VALUES ('e','agent','host','tamper_detected','info','{}',2,2)`)
					.run(),
			).toThrow(/append-only/);
			expect(db.prepare("SELECT severity FROM agent_audit_events WHERE id='e'").get()?.severity).toBe("critical");
		} finally {
			db.close();
		}
	});
});
