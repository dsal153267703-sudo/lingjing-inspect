/** Shared Excel header styling, remediation status labels, and progress aggregation. */
import type ExcelJS from "exceljs";
import type { RemediationTask } from "../inspection-store.js";
import type { createInventoryStore } from "../inventory-store.js";

type InventoryStore = ReturnType<typeof createInventoryStore>;

export interface RemediationProgressSummary {
	total: number;
	closed: number;
	onTime: number;
	overdue: number;
	onTimeRate: number;
	overdueRate: number;
	byDepartment: Record<string, { total: number; closed: number; onTime: number; overdue: number }>;
}

export function styleWorksheetHeader(sheet: ExcelJS.Worksheet, headers: string[], widths: number[]): void {
	sheet.columns = headers.map((header, index) => ({ header, key: `c${index}`, width: widths[index] ?? 20 }));
	sheet.views = [{ state: "frozen", ySplit: 1 }];
	sheet.autoFilter = { from: { row: 1, column: 1 }, to: { row: 1, column: headers.length } };
	const heading = sheet.getRow(1);
	heading.font = { bold: true, color: { argb: "FFFFFFFF" } };
	heading.fill = { type: "pattern", pattern: "solid", fgColor: { argb: "FF1E3A5F" } };
}

export function remediationStatusLabel(status: string, fallback = "未建工单"): string {
	switch (status) {
		case "open":
			return "待整改";
		case "in_progress":
			return "整改中";
		case "pending_verify":
			return "待人工核验";
		case "verified_closed":
			return "已核验闭环";
		case "overdue":
			return "已逾期";
		case "disputed":
			return "误报争议";
		case "escalated":
			return "人工升级";
		case "accepted_risk":
			return "已接受风险";
		default:
			return status || fallback;
	}
}

export function computeRemediationProgress(
	tasks: readonly RemediationTask[],
	inventory: Pick<InventoryStore, "getSystem">,
	now: number,
): RemediationProgressSummary {
	const result: RemediationProgressSummary = {
		total: 0,
		closed: 0,
		onTime: 0,
		overdue: 0,
		onTimeRate: 0,
		overdueRate: 0,
		byDepartment: {},
	};
	for (const task of tasks) {
		const department = inventory.getSystem(task.system_id)?.department ?? "未分类";
		const group = result.byDepartment[department] ?? { total: 0, closed: 0, onTime: 0, overdue: 0 };
		result.byDepartment[department] = group;
		result.total++;
		group.total++;
		if (task.status === "verified_closed") {
			result.closed++;
			group.closed++;
		}
		if (task.status === "verified_closed" && task.closed_at !== null && task.closed_at <= task.due_at) {
			result.onTime++;
			group.onTime++;
		}
		if (task.status !== "verified_closed" && task.status !== "accepted_risk" && task.due_at < now) {
			result.overdue++;
			group.overdue++;
		}
	}
	result.onTimeRate = result.total ? result.onTime / result.total : 0;
	result.overdueRate = result.total ? result.overdue / result.total : 0;
	return result;
}
