import {
	BellOutlined,
	LockOutlined,
	LogoutOutlined,
	RocketOutlined,
	SafetyOutlined,
	UserOutlined,
} from "@ant-design/icons";
import { Alert, ConfigProvider } from "antd";
import zhCN from "antd/locale/zh_CN";
import { useCallback, useEffect, useState } from "react";
import { apiJson, postJson } from "./lib/api.js";
import { type ConsoleEvent, connectConsoleSocket } from "./lib/console-ws.js";
import { auditEventLabel, parseSafeAuditDetail } from "./lib/labels.js";
import { AgentsPage } from "./pages/AgentsPage.js";
import { CampaignsPage } from "./pages/CampaignsPage.js";
import { clearDismissedCriticalAlerts, DashboardPage } from "./pages/DashboardPage.js";
import { ExitAuditPage } from "./pages/ExitAuditPage.js";
import { FillPage } from "./pages/FillPage.js";
import { InventoryPage } from "./pages/InventoryPage.js";
import { RemediationPage } from "./pages/RemediationPage.js";
import { ReportsPage } from "./pages/ReportsPage.js";
import { RulesPage } from "./pages/RulesPage.js";
import { SettingsPage } from "./pages/SettingsPage.js";
import { TriagePage } from "./pages/TriagePage.js";
import {
	allowedPagesForUser,
	type ConsoleUserSession,
	canAccessPage,
	hasUserPermission,
	Navigation,
	type PageId,
	pageFromPath,
	pageMeta,
} from "./shell/navigation.js";
import "./app.css";

export interface SessionState {
	authenticated: boolean;
	setupRequired: boolean;
	user?: ConsoleUserSession | undefined;
}
type AuthStage = "loading" | "gate" | "setup" | "login" | "ready";

const antdTheme = {
	token: {
		colorPrimary: "#165dff",
		colorInfo: "#0ea5e9",
		colorSuccess: "#0f9f6e",
		colorWarning: "#d97706",
		colorError: "#e11d48",
		colorTextBase: "#0f172a",
		colorBgLayout: "#f1f5fb",
		colorBgContainer: "#ffffff",
		colorBorderSecondary: "#e4ecf5",
		borderRadius: 10,
		borderRadiusLG: 14,
		borderRadiusSM: 8,
		fontFamily: 'Inter, "Microsoft YaHei", "PingFang SC", "Noto Sans SC", system-ui, sans-serif',
	},
	components: {
		Card: {
			borderRadiusLG: 16,
			headerFontSize: 15,
			headerFontSizeSM: 14,
		},
		Table: {
			headerBg: "#f5f8fd",
			headerColor: "#334155",
			rowHoverBg: "#eef5ff",
			borderColor: "#e8eff7",
			cellPaddingBlockSM: 10,
		},
		Button: {
			borderRadius: 9,
			controlHeight: 36,
			fontWeight: 500,
		},
		Input: {
			borderRadius: 9,
			controlHeight: 36,
		},
		Select: {
			borderRadius: 9,
			controlHeight: 36,
		},
		Tag: {
			borderRadiusSM: 999,
		},
		Modal: {
			borderRadiusLG: 18,
		},
	},
};

function ShieldEmblem({ size = 34 }: { size?: number }) {
	return (
		<svg className="brand-emblem" width={size} height={size} viewBox="0 0 40 40" fill="none" aria-hidden="true">
			<circle
				className="emblem-orbit"
				cx="20"
				cy="20"
				r="18"
				stroke="url(#emblemGrad)"
				strokeWidth="1.5"
				strokeDasharray="4 4"
			/>
			<path
				d="M20 5.5L31.5 10.2V19.6C31.5 26.8 26.7 32.7 20 35C13.3 32.7 8.5 26.8 8.5 19.6V10.2L20 5.5Z"
				fill="url(#shieldFill)"
				stroke="url(#emblemGrad)"
				strokeWidth="1.6"
			/>
			<path
				d="M15.4 20.2L18.6 23.4L25.2 16.6"
				stroke="#e0f2fe"
				strokeWidth="2.3"
				strokeLinecap="round"
				strokeLinejoin="round"
			/>
			<defs>
				<linearGradient id="emblemGrad" x1="4" y1="4" x2="36" y2="36" gradientUnits="userSpaceOnUse">
					<stop stopColor="#38bdf8" />
					<stop offset="1" stopColor="#2563eb" />
				</linearGradient>
				<linearGradient id="shieldFill" x1="10" y1="6" x2="30" y2="34" gradientUnits="userSpaceOnUse">
					<stop stopColor="#1d4ed8" stopOpacity="0.92" />
					<stop offset="1" stopColor="#0f172a" stopOpacity="0.95" />
				</linearGradient>
			</defs>
		</svg>
	);
}

function currentPath(initialPath?: string): string {
	return initialPath ?? (typeof window === "undefined" ? "/" : window.location.pathname);
}

function publicFillToken(path: string): string | null {
	return /^\/fill\/([A-Za-z0-9_-]{43})\/?$/.exec(path)?.[1] ?? null;
}

function AuthPanel({ stage, onReady }: { stage: "gate" | "setup" | "login"; onReady: () => void }) {
	const [username, setUsername] = useState("admin");
	const [password, setPassword] = useState("");
	const [gate, setGate] = useState("");
	const [busy, setBusy] = useState(false);
	const [error, setError] = useState("");
	const submit = async (): Promise<void> => {
		setBusy(true);
		setError("");
		try {
			if (stage === "gate") {
				if (!/^[A-Za-z0-9_-]+$/.test(gate)) throw new Error("隐藏入口令牌格式无效");
				const response = await fetch(`/${gate}`, { redirect: "follow", cache: "no-store", credentials: "same-origin" });
				if (!response.ok || !response.redirected) throw new Error("隐藏入口令牌无效");
				onReady();
				return;
			}
			await postJson(stage === "setup" ? "/api/auth/setup" : "/api/auth/login", { username, password });
			setPassword("");
			clearDismissedCriticalAlerts();
			onReady();
		} catch (cause) {
			setError(cause instanceof Error ? cause.message : "认证失败");
		} finally {
			setBusy(false);
		}
	};
	return (
		<main className="auth-screen">
			<div className="auth-backdrop" aria-hidden="true">
				<span className="auth-orb auth-orb-a" />
				<span className="auth-orb auth-orb-b" />
				<span className="auth-grid" />
			</div>
			<section className="auth-card">
				<div className="auth-brand-row">
					<ShieldEmblem size={44} />
					<div>
						<h1>灵镜智查</h1>
						<span className="auth-subtitle">LingJing Inspect · 智能安全排查与终端防护管理平台</span>
					</div>
				</div>
				<div className="auth-pills">
					<span>
						<SafetyOutlined /> 内网安全防护
					</span>
					<span>动态校验审计</span>
				</div>
				<p className="auth-stage-desc">
					{stage === "gate"
						? "请输入启动日志中显示的隐藏入口令牌"
						: stage === "setup"
							? "首次使用：设置管理员口令（至少 12 位）"
							: "管理员登录 / 授权用户登录"}
				</p>
				{error && (
					<p role="alert" className="form-error">
						{error}
					</p>
				)}
				<form
					onSubmit={(event) => {
						event.preventDefault();
						void submit();
					}}
				>
					{stage === "gate" ? (
						<label>
							<span>入口令牌</span>
							<div className="auth-input-wrap">
								<LockOutlined className="auth-input-icon" />
								<input
									autoComplete="off"
									placeholder="粘贴终端显示的隐藏入口令牌"
									value={gate}
									onChange={(event) => setGate(event.target.value)}
									required
								/>
							</div>
						</label>
					) : (
						<>
							<label>
								<span>用户名</span>
								<div className="auth-input-wrap">
									<UserOutlined className="auth-input-icon" />
									<input
										autoComplete="username"
										placeholder="输入管理员或授权用户账号"
										value={username}
										onChange={(event) => setUsername(event.target.value)}
										required
									/>
								</div>
							</label>
							<label>
								<span>口令</span>
								<div className="auth-input-wrap">
									<LockOutlined className="auth-input-icon" />
									<input
										type="password"
										placeholder="输入账号口令"
										autoComplete={stage === "setup" ? "new-password" : "current-password"}
										value={password}
										onChange={(event) => setPassword(event.target.value)}
										required
									/>
								</div>
							</label>
						</>
					)}
					<button type="submit" disabled={busy}>
						{busy
							? "正在验证…"
							: stage === "gate"
								? "进入管理台"
								: stage === "setup"
									? "创建管理员并进入"
									: "登录控制台"}
					</button>
				</form>
			</section>
		</main>
	);
}

function AdminPage({
	page,
	navigate,
	user,
	liveAlertSeq,
}: {
	page: PageId;
	navigate: (page: PageId) => void;
	user?: ConsoleUserSession | undefined;
	liveAlertSeq?: number;
}) {
	if (!canAccessPage(user, page)) {
		return (
			<Alert
				type="warning"
				showIcon
				title="当前账号暂无访问该模块的权限"
				description="请联系系统管理员在「系统设置 → 用户与权限」中为您的账号分配所需模块权限。"
			/>
		);
	}
	switch (page) {
		case "dashboard":
			return (
				<DashboardPage
					currentUser={user}
					liveAlertSeq={liveAlertSeq ?? 0}
					onNavigate={(value) => {
						const next = pageFromPath(`/${value}`);
						if (next && canAccessPage(user, next)) navigate(next);
					}}
				/>
			);
		case "campaigns":
			return <CampaignsPage currentUser={user} />;
		case "inventory":
			return <InventoryPage currentUser={user} />;
		case "triage":
			return <TriagePage currentUser={user} />;
		case "remediation":
			return <RemediationPage currentUser={user} />;
		case "rules":
			return <RulesPage currentUser={user} />;
		case "reports":
			return <ReportsPage currentUser={user} />;
		case "agents":
			return <AgentsPage currentUser={user} liveAlertSeq={liveAlertSeq ?? 0} />;
		case "exit-audit":
			return <ExitAuditPage currentUser={user} liveAlertSeq={liveAlertSeq ?? 0} />;
		case "settings":
			return <SettingsPage currentUser={user} />;
	}
}

function AdminApp({
	initialPath,
	initialSession,
}: {
	initialPath?: string | undefined;
	initialSession?: SessionState | undefined;
}) {
	const [page, setPage] = useState<PageId>(() => pageFromPath(currentPath(initialPath)) ?? "dashboard");
	const [sessionUser, setSessionUser] = useState<ConsoleUserSession | undefined>(initialSession?.user);
	const [stage, setStage] = useState<AuthStage>(
		initialSession
			? initialSession.authenticated
				? "ready"
				: initialSession.setupRequired
					? "setup"
					: "login"
			: "loading",
	);
	const [alert, setAlert] = useState("");
	const [liveAlertSeq, setLiveAlertSeq] = useState(0);
	const refresh = useCallback((): void => {
		void apiJson<SessionState>("/api/auth/session")
			.then((session) => {
				if (session.authenticated && session.user) {
					setSessionUser(session.user);
					const allowed = allowedPagesForUser(session.user);
					setPage((currentPage) => {
						const requested =
							typeof window !== "undefined" ? (pageFromPath(window.location.pathname) ?? currentPage) : currentPage;
						const resolved =
							allowed.length === 0 || allowed.includes(requested) ? requested : (allowed[0] ?? "dashboard");
						if (typeof window !== "undefined" && window.location.pathname !== `/${resolved}`) {
							window.history.replaceState(null, "", `/${resolved}`);
						}
						return resolved;
					});
					setStage("ready");
					return;
				}
				setSessionUser(undefined);
				setStage(session.setupRequired ? "setup" : "login");
			})
			.catch((cause: unknown) =>
				setStage(cause && typeof cause === "object" && "status" in cause && cause.status === 404 ? "gate" : "login"),
			);
	}, []);
	useEffect(() => {
		if (!initialSession) refresh();
	}, [initialSession, refresh]);
	useEffect(() => {
		const onPop = (): void => setPage(pageFromPath(window.location.pathname) ?? "dashboard");
		window.addEventListener("popstate", onPop);
		return () => window.removeEventListener("popstate", onPop);
	}, []);
	const canSubscribeAlerts =
		!sessionUser ||
		sessionUser.role === "admin" ||
		["agents:read", "agents:manage", "exit_audit:read", "exit_audit:approve"].some((perm) =>
			sessionUser.permissions.includes(perm),
		);
	useEffect(() => {
		if (stage !== "ready" || !canSubscribeAlerts) return;
		return connectConsoleSocket((event: ConsoleEvent) => {
			if (event.t === "agent_presence") {
				setLiveAlertSeq((seq) => seq + 1);
				return;
			}
			if (event.t === "agent_alert") {
				setLiveAlertSeq((seq) => seq + 1);
				if (event.event?.severity === "info") return;
				const parsed = event.event?.detailJson
					? parseSafeAuditDetail(event.event.detailJson, event.event.eventType)
					: null;
				const label = event.event?.eventType
					? auditEventLabel(event.event.eventType, event.event.detailJson)
					: "异常离线";
				const reasonSuffix = parsed?.offlineReason ? ` · ${parsed.offlineReason}` : "";
				setAlert(`终端异常告警：${event.event?.hostname ?? event.event?.id ?? "未知终端"}（${label}${reasonSuffix}）`);
			}
		});
	}, [stage, canSubscribeAlerts]);
	const navigate = (next: PageId): void => {
		setPage(next);
		if (typeof window !== "undefined") {
			window.history.pushState(null, "", `/${next}`);
			window.scrollTo({ top: 0, behavior: "smooth" });
		}
	};
	const logout = (): void => {
		clearDismissedCriticalAlerts();
		setAlert("");
		void postJson("/api/auth/logout", {})
			.then(() => {
				setSessionUser(undefined);
				setStage("login");
			})
			.catch(() => {
				setSessionUser(undefined);
				setStage("login");
			});
	};
	if (stage === "loading")
		return (
			<main className="auth-screen">
				<div className="auth-backdrop" aria-hidden="true">
					<span className="auth-orb auth-orb-a" />
					<span className="auth-orb auth-orb-b" />
				</div>
				<div className="auth-loading-pill">
					<ShieldEmblem size={32} />
					<output>正在检查登录状态…</output>
				</div>
			</main>
		);
	if (stage !== "ready") return <AuthPanel stage={stage} onReady={refresh} />;
	const allowedSet = sessionUser ? new Set<PageId>(allowedPagesForUser(sessionUser)) : undefined;
	const current = pageMeta(page);
	return (
		<ConfigProvider locale={zhCN} theme={antdTheme}>
			<div className="console-shell">
				<aside className="console-sidebar">
					<div className="sidebar-glow" aria-hidden="true" />
					<div className="brand">
						<ShieldEmblem size={36} />
						<div className="brand-copy">
							<strong>灵镜智查</strong>
							<span>LingJing Inspect</span>
						</div>
					</div>
					<Navigation active={page} onNavigate={navigate} allowedPages={allowedSet} />
					<div className="sidebar-footer">
						<div className="telemetry-card">
							<span className="live-dot" aria-hidden="true" />
							<div>
								<strong>系统运行正常</strong>
								<small>安全审计防护中</small>
							</div>
						</div>
					</div>
				</aside>
				<div className="console-content">
					<header className="console-header">
						<div className="header-left">
							<span className="header-domain">{current.domain}</span>
							<span className="header-sep" aria-hidden="true">
								/
							</span>
							<strong className="header-page">{current.label}</strong>
						</div>
						<div className="header-actions">
							{sessionUser && (
								<span className="header-status-chip" title={`当前登录：${sessionUser.username}`}>
									<UserOutlined />
									{sessionUser.displayName || sessionUser.username} ·{" "}
									{sessionUser.role === "admin" ? "管理员" : "普通用户"}
								</span>
							)}
							<span className="header-status-chip">
								<span className="live-dot" aria-hidden="true" />
								实时监控就绪
							</span>
							{page !== "campaigns" && hasUserPermission(sessionUser, "campaigns:manage") && (
								<button type="button" className="header-quick-btn" onClick={() => navigate("campaigns")}>
									<RocketOutlined /> 发起排查
								</button>
							)}
							<button type="button" className="header-logout-btn" onClick={logout}>
								<LogoutOutlined /> 退出登录
							</button>
						</div>
					</header>
					{alert && (
						<div className="console-alert" role="alert">
							<span className="console-alert-text">
								<BellOutlined className="alert-bell-shake" />
								{alert}
							</span>
							<div className="console-alert-actions">
								{canAccessPage(sessionUser, "exit-audit") && (
									<button type="button" onClick={() => navigate("exit-audit")}>
										查看审计
									</button>
								)}
								<button type="button" aria-label="关闭实时告警提示" onClick={() => setAlert("")}>
									×
								</button>
							</div>
						</div>
					)}
					<main className="console-main">
						<div key={page} className="page-stage">
							<AdminPage page={page} navigate={navigate} user={sessionUser} liveAlertSeq={liveAlertSeq} />
						</div>
					</main>
				</div>
			</div>
		</ConfigProvider>
	);
}

/** Public fill bypasses the administrator component tree and cookie-based login. */
export function App(props: { initialPath?: string; initialSession?: SessionState } = {}) {
	const path = currentPath(props.initialPath);
	const token = publicFillToken(path);
	if (token) return <FillPage token={token} />;
	if (path.startsWith("/fill/"))
		return (
			<main className="auth-screen" role="alert">
				<div className="auth-card">填报链接格式无效</div>
			</main>
		);
	return <AdminApp initialPath={props.initialPath} initialSession={props.initialSession} />;
}
