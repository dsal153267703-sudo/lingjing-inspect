/** Four business domains only; public fill never imports or renders this shell. */
export const navigationGroups = [
	{
		title: "排查工作台",
		items: [
			{ id: "dashboard", label: "排查总览" },
			{ id: "campaigns", label: "排查发起" },
			{ id: "inventory", label: "资产与 SBOM" },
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
		title: "检查终端与退出审计",
		items: [
			{ id: "agents", label: "检查终端" },
			{ id: "exit-audit", label: "退出审计" },
		],
	},
	{ title: "系统设置", items: [{ id: "settings", label: "系统设置" }] },
] as const;

export type PageId = (typeof navigationGroups)[number]["items"][number]["id"];
const pageIds = new Set<string>(navigationGroups.flatMap((group) => group.items.map((item) => item.id)));

export function pageFromPath(pathname: string): PageId | null {
	const candidate = pathname === "/" ? "dashboard" : pathname.replace(/^\//, "").replace(/\/$/, "");
	return pageIds.has(candidate) ? (candidate as PageId) : null;
}

export function Navigation({ active, onNavigate }: { active: PageId; onNavigate: (page: PageId) => void }) {
	return (
		<nav className="sentinel-navigation" aria-label="主导航">
			{navigationGroups.map((group) => (
				<section key={group.title} className="sentinel-navigation-group">
					<h2>{group.title}</h2>
					<ul>
						{group.items.map((item) => (
							<li key={item.id}>
								<a
									href={`/${item.id}`}
									aria-current={active === item.id ? "page" : undefined}
									onClick={(event) => {
										event.preventDefault();
										onNavigate(item.id);
									}}
								>
									{item.label}
								</a>
							</li>
						))}
					</ul>
				</section>
			))}
		</nav>
	);
}
