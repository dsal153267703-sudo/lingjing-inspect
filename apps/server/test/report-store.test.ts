import { describe, expect, it } from "vitest";
import { openDatabase } from "../src/db.js";
import { createReportStore } from "../src/report-store.js";

function insertCampaign(db: ReturnType<typeof openDatabase>, id: string): void {
	db.prepare(
		"INSERT INTO inspection_campaigns (id, title, risk_type, scope_summary, status, created_by, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
	).run(id, `Campaign ${id}`, "baseline", "All systems", "draft", "admin", 100, 100);
}

describe("report store", () => {
	it("creates, paginates, updates and deletes reports in the unified database", () => {
		const db = openDatabase(":memory:");
		try {
			insertCampaign(db, "campaign-1");
			insertCampaign(db, "campaign-2");
			const store = createReportStore(db);
			const report = store.create({
				id: "report-1",
				campaign_id: "campaign-1",
				title: "Initial draft",
				markdown_content: "# Draft",
				html_content: "<h1>Draft</h1>",
				created_by: "admin",
				created_at: 101,
			});
			expect(report.id).toBe("report-1");
			store.create({
				id: "report-2",
				campaign_id: "campaign-1",
				title: "Second draft",
				markdown_content: "# Second",
				html_content: "<h1>Second</h1>",
				created_by: "admin",
				created_at: 102,
			});
			store.create({
				id: "report-3",
				campaign_id: "campaign-2",
				title: "Other",
				markdown_content: "# Other",
				html_content: "<h1>Other</h1>",
				created_by: "admin",
				created_at: 103,
			});
			expect(store.listByCampaign("campaign-1").map((item) => item.id)).toEqual(["report-2", "report-1"]);
			expect(store.list({ limit: 1, offset: 1 }).map((item) => item.id)).toEqual(["report-2"]);
			expect(store.update("report-1", { title: "Final", markdown_content: "# Final" })).toMatchObject({
				title: "Final",
				markdown_content: "# Final",
				html_content: "<h1>Draft</h1>",
			});
			expect(store.update("missing", { title: "No-op" })).toBeUndefined();
			expect(store.delete("report-2")).toBe(true);
			expect(store.delete("report-2")).toBe(false);
			expect(store.listByCampaign("campaign-1")).toHaveLength(1);
			expect(() => store.list({ limit: 0 })).toThrow(RangeError);
		} finally {
			db.close();
		}
	});

	it("rejects orphan reports and cascades campaign deletion", () => {
		const db = openDatabase(":memory:");
		try {
			const store = createReportStore(db);
			const input = {
				id: "report-1",
				campaign_id: "campaign-1",
				title: "Summary",
				markdown_content: "# Summary",
				html_content: "<h1>Summary</h1>",
				created_by: "admin",
				created_at: 100,
			};
			expect(() => store.create(input)).toThrow();
			insertCampaign(db, "campaign-1");
			store.create(input);
			db.prepare("DELETE FROM inspection_campaigns WHERE id = ?").run("campaign-1");
			expect(store.get("report-1")).toBeUndefined();
		} finally {
			db.close();
		}
	});
});
