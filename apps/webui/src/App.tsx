import { useCallback, useEffect, useState } from "react";
import { apiJson, postJson } from "./lib/api.js";
import { type ConsoleEvent, connectConsoleSocket } from "./lib/console-ws.js";
import { AgentsPage } from "./pages/AgentsPage.js";
import { CampaignsPage } from "./pages/CampaignsPage.js";
import { DashboardPage } from "./pages/DashboardPage.js";
import { ExitAuditPage } from "./pages/ExitAuditPage.js";
import { FillPage } from "./pages/FillPage.js";
import { InventoryPage } from "./pages/InventoryPage.js";
import { RemediationPage } from "./pages/RemediationPage.js";
import { ReportsPage } from "./pages/ReportsPage.js";
import { RulesPage } from "./pages/RulesPage.js";
import { SettingsPage } from "./pages/SettingsPage.js";
import { TriagePage } from "./pages/TriagePage.js";
import { Navigation, type PageId, pageFromPath } from "./shell/navigation.js";
import "./app.css";

export interface SessionState {
	authenticated: boolean;
	setupRequired: boolean;
}
type AuthStage = "loading" | "gate" | "setup" | "login" | "ready";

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
			onReady();
		} catch (cause) {
			setError(cause instanceof Error ? cause.message : "认证失败");
		} finally {
			setBusy(false);
		}
	};
	return (
		<main className="auth-screen">
			<section className="auth-card">
				<h1>SentinelInspect</h1>
				<p>
					{stage === "gate"
						? "请输入启动日志中显示的隐藏入口令牌"
						: stage === "setup"
							? "首次使用：设置管理员口令"
							: "管理员登录"}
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
							入口令牌
							<input autoComplete="off" value={gate} onChange={(event) => setGate(event.target.value)} required />
						</label>
					) : (
						<>
							<label>
								用户名
								<input
									autoComplete="username"
									value={username}
									onChange={(event) => setUsername(event.target.value)}
									required
								/>
							</label>
							<label>
								口令
								<input
									type="password"
									autoComplete={stage === "setup" ? "new-password" : "current-password"}
									value={password}
									onChange={(event) => setPassword(event.target.value)}
									required
								/>
							</label>
						</>
					)}
					<button type="submit" disabled={busy}>
						{busy ? "请稍候…" : stage === "gate" ? "进入" : stage === "setup" ? "创建管理员" : "登录"}
					</button>
				</form>
			</section>
		</main>
	);
}

function AdminPage({ page, navigate }: { page: PageId; navigate: (page: PageId) => void }) {
	switch (page) {
		case "dashboard":
			return (
				<DashboardPage
					onNavigate={(value) => {
						const next = pageFromPath(`/${value}`);
						if (next) navigate(next);
					}}
				/>
			);
		case "campaigns":
			return <CampaignsPage />;
		case "inventory":
			return <InventoryPage />;
		case "triage":
			return <TriagePage />;
		case "remediation":
			return <RemediationPage />;
		case "rules":
			return <RulesPage />;
		case "reports":
			return <ReportsPage />;
		case "agents":
			return <AgentsPage />;
		case "exit-audit":
			return <ExitAuditPage />;
		case "settings":
			return <SettingsPage />;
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
	const refresh = useCallback((): void => {
		void apiJson<SessionState>("/api/auth/session")
			.then((session) => setStage(session.authenticated ? "ready" : session.setupRequired ? "setup" : "login"))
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
	useEffect(() => {
		if (stage !== "ready") return;
		return connectConsoleSocket((event: ConsoleEvent) => {
			if (event.t === "agent_alert")
				setAlert(
					`终端异常告警：${event.event?.hostname ?? event.event?.id ?? "未知终端"}（${event.event?.eventType ?? "异常退出"}）`,
				);
		});
	}, [stage]);
	const navigate = (next: PageId): void => {
		setPage(next);
		if (typeof window !== "undefined") window.history.pushState(null, "", `/${next}`);
	};
	const logout = (): void => {
		void postJson("/api/auth/logout", {})
			.then(() => setStage("login"))
			.catch(() => setStage("login"));
	};
	if (stage === "loading")
		return (
			<main className="auth-screen">
				<output>正在检查登录状态…</output>
			</main>
		);
	if (stage !== "ready") return <AuthPanel stage={stage} onReady={refresh} />;
	return (
		<div className="console-shell">
			<aside className="console-sidebar">
				<div className="brand">
					SentinelInspect<span>全链排查工作台</span>
				</div>
				<Navigation active={page} onNavigate={navigate} />
			</aside>
			<div className="console-content">
				<header className="console-header">
					<strong>SentinelInspect</strong>
					<button type="button" onClick={logout}>
						退出登录
					</button>
				</header>
				{alert && (
					<div className="console-alert" role="alert">
						{alert}
						<button type="button" onClick={() => setAlert("")}>
							关闭
						</button>
					</div>
				)}
				<main className="console-main">
					<AdminPage page={page} navigate={navigate} />
				</main>
			</div>
		</div>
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
				填报链接格式无效
			</main>
		);
	return <AdminApp initialPath={props.initialPath} initialSession={props.initialSession} />;
}
