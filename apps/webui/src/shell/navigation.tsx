/** Four business domains only; public fill never imports or renders this shell. */
import {
	AuditOutlined,
	BookOutlined,
	CheckCircleOutlined,
	DashboardOutlined,
	DatabaseOutlined,
	DesktopOutlined,
	FileTextOutlined,
	RocketOutlined,
	SafetyCertificateOutlined,
	SettingOutlined,
} from "@ant-design/icons";
import type { ReactNode } from "react";

export const navigationGroups = [
	{
		title: "排查工作台",
		items: [
			{ id: "dashboard", label: "排查总览" },
			{ id: "campaigns", label: "排查发起" },
			{ id: "inventory", label: "资产与组件" },
			{ id: "triage", label: "结果甄别" },
			{ id: "remediation", label: "整改跟踪" },
		],
	},
	{
		title: "规则与报告",
		items: [
			{ id: "rules", label: "规则库" },
			{ id: "reports", label: "报告中心" },
		],
	},
	{
		title: "灵镜探针与退出审计",
		items: [
			{ id: "agents", label: "灵镜探针" },
			{ id: "exit-audit", label: "退出审计" },
		],
	},
	{ title: "系统设置", items: [{ id: "settings", label: "系统设置" }] },
] as const;

export type PageId = (typeof navigationGroups)[number]["items"][number]["id"];
const pageIds = new Set<string>(navigationGroups.flatMap((group) => group.items.map((item) => item.id)));

export interface ConsoleUserSession {
	id: string;
	username: string;
	displayName: string;
	role: "admin" | "user";
	permissions: string[];
	assignedSystemIds?: string[];
	assignedComponentIds?: string[];
	componentScopedSystemIds?: string[];
	isPrimaryAdmin: boolean;
}

export const REMEDIATION_GRANULAR_PERMISSIONS = [
	"remediation:read",
	"remediation:submit",
	"remediation:dispute",
	"remediation:escalate",
	"remediation:retest",
	"remediation:finalize",
	"remediation:resolve",
	"remediation:scan",
] as const;

const pageRequiredPermissions: Record<PageId, readonly string[]> = {
	dashboard: ["dashboard:view"],
	campaigns: ["campaigns:manage"],
	inventory: ["inventory:read", "inventory:write", "inventory:delete"],
	triage: ["triage:manage"],
	remediation: [...REMEDIATION_GRANULAR_PERMISSIONS, "remediation:manage"],
	rules: ["rules:read", "rules:write", "rules:delete"],
	reports: ["reports:read", "reports:write"],
	agents: ["agents:read", "agents:manage"],
	"exit-audit": ["exit_audit:read", "exit_audit:approve"],
	settings: ["settings:models", "settings:im"],
};

export function hasUserPermission(user: ConsoleUserSession | undefined, permission: string): boolean {
	if (!user) return true;
	return user.role === "admin" || user.permissions.includes(permission);
}

export function hasRemediationPermission(user: ConsoleUserSession | undefined, permission: string): boolean {
	if (!user) return true;
	return (
		user.role === "admin" || user.permissions.includes(permission) || user.permissions.includes("remediation:manage")
	);
}

export function isComponentRestricted(user: ConsoleUserSession | undefined, systemId: string): boolean {
	return Boolean(user && user.role !== "admin" && user.componentScopedSystemIds?.includes(systemId));
}

export function canAccessPage(user: ConsoleUserSession | undefined, page: PageId): boolean {
	if (!user || user.role === "admin") return true;
	return pageRequiredPermissions[page].some((perm) => user.permissions.includes(perm));
}

export function allowedPagesForUser(user: ConsoleUserSession | undefined): PageId[] {
	return navigationGroups
		.flatMap((group) => group.items.map((item) => item.id))
		.filter((id) => canAccessPage(user, id));
}

const pageIcons: Record<PageId, ReactNode> = {
	dashboard: <DashboardOutlined />,
	campaigns: <RocketOutlined />,
	inventory: <DatabaseOutlined />,
	triage: <AuditOutlined />,
	remediation: <CheckCircleOutlined />,
	rules: <BookOutlined />,
	reports: <FileTextOutlined />,
	agents: <DesktopOutlined />,
	"exit-audit": <SafetyCertificateOutlined />,
	settings: <SettingOutlined />,
};

export function pageMeta(id: PageId): { domain: string; label: string } {
	for (const group of navigationGroups) {
		for (const item of group.items) {
			if (item.id === id) return { domain: group.title, label: item.label };
		}
	}
	return { domain: "排查工作台", label: "排查总览" };
}

export function pageFromPath(pathname: string): PageId | null {
	const candidate = pathname === "/" ? "dashboard" : pathname.replace(/^\//, "").replace(/\/$/, "");
	return pageIds.has(candidate) ? (candidate as PageId) : null;
}

export function Navigation({
	active,
	onNavigate,
	allowedPages,
}: {
	active: PageId;
	onNavigate: (page: PageId) => void;
	allowedPages?: ReadonlySet<PageId> | undefined;
}) {
	return (
		<nav className="sentinel-navigation" aria-label="主导航">
			{navigationGroups.map((group) => {
				const visibleItems = allowedPages ? group.items.filter((item) => allowedPages.has(item.id)) : group.items;
				if (visibleItems.length === 0) return null;
				return (
					<section key={group.title} className="sentinel-navigation-group">
						<h2>{group.title}</h2>
						<ul>
							{visibleItems.map((item) => (
								<li key={item.id}>
									<a
										href={`/${item.id}`}
										aria-current={active === item.id ? "page" : undefined}
										onClick={(event) => {
											event.preventDefault();
											onNavigate(item.id);
										}}
									>
										<span className="nav-icon" aria-hidden="true">
											{pageIcons[item.id]}
										</span>
										<span className="nav-label">{item.label}</span>
										<span className="nav-active-dot" aria-hidden="true" />
									</a>
								</li>
							))}
						</ul>
					</section>
				);
			})}
		</nav>
	);
}
