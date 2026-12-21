import type { DatabaseSync } from "node:sqlite";

export interface InspectionReport {
	id: string;
	campaign_id: string;
	title: string;
	markdown_content: string;
	html_content: string;
	created_by: string;
	created_by_role?: "admin" | "user";
	scope_systems_json?: string;
	created_at: number;
}

export interface ReportPage {
	limit?: number;
	offset?: number;
}

export type ReportPatch = Partial<Pick<InspectionReport, "title" | "markdown_content" | "html_content">>;

function pageValues(page: ReportPage = {}): { limit: number; offset: number } {
	const limit = page.limit ?? 100;
	const offset = page.offset ?? 0;
	if (!Number.isSafeInteger(limit) || limit < 1 || limit > 200 || !Number.isSafeInteger(offset) || offset < 0) {
		throw new RangeError("Pagination requires limit 1..200 and offset >= 0");
	}
	return { limit, offset };
}

/** Archived reports remain in the same database as their campaigns. */
export function createReportStore(db: DatabaseSync) {
	const insert = db.prepare(
		"INSERT INTO inspection_reports (id, campaign_id, title, markdown_content, html_content, created_by, created_by_role, scope_systems_json, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
	);
	const getById = db.prepare("SELECT * FROM inspection_reports WHERE id = ?");
	const listAll = db.prepare("SELECT * FROM inspection_reports ORDER BY created_at DESC, id LIMIT ? OFFSET ?");
	const listByCampaign = db.prepare(
		"SELECT * FROM inspection_reports WHERE campaign_id = ? ORDER BY created_at DESC, id LIMIT ? OFFSET ?",
	);
	const remove = db.prepare("DELETE FROM inspection_reports WHERE id = ?");
	return {
		create(input: InspectionReport): InspectionReport {
			insert.run(
				input.id,
				input.campaign_id,
				input.title,
				input.markdown_content,
				input.html_content,
				input.created_by,
				input.created_by_role ?? "admin",
				input.scope_systems_json ?? "[]",
				input.created_at,
			);
			return getById.get(input.id) as unknown as InspectionReport;
		},
		get(id: string): InspectionReport | undefined {
			return getById.get(id) as unknown as InspectionReport | undefined;
		},
		list(page?: ReportPage): InspectionReport[] {
			const { limit, offset } = pageValues(page);
			return listAll.all(limit, offset) as unknown as InspectionReport[];
		},
		listByCampaign(campaignId: string, page?: ReportPage): InspectionReport[] {
			const { limit, offset } = pageValues(page);
			return listByCampaign.all(campaignId, limit, offset) as unknown as InspectionReport[];
		},
		update(id: string, changes: ReportPatch): InspectionReport | undefined {
			const current = getById.get(id) as unknown as InspectionReport | undefined;
			if (!current) return undefined;
			const next = { ...current, ...changes };
			db.prepare("UPDATE inspection_reports SET title = ?, markdown_content = ?, html_content = ? WHERE id = ?").run(
				next.title,
				next.markdown_content,
				next.html_content,
				id,
			);
			return getById.get(id) as unknown as InspectionReport;
		},
		delete(id: string): boolean {
			return remove.run(id).changes > 0;
		},
	};
}
