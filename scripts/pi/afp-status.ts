/**
 * Pi extension: Agent Plan AFP quota in the footer status bar.
 *
 * Source of truth: passwdCask repo `scripts/pi/afp-status.ts`
 * Install (global): `cp scripts/pi/afp-status.ts ~/.pi/agent/extensions/afp-status.ts`
 * Reload in pi: `/reload`
 *
 * Shows: `AFP 5h 24% (494/2000) · wk 91% [soft]` (5h + weekly windows of
 * Agent Plan Personal; thresholds match scripts/afp.sh: 5h soft 75 / hard 85,
 * weekly soft 88 / hard 95; env overrides AFP_SOFT/AFP_HARD/AFP_WEEKLY_SOFT/AFP_WEEKLY_HARD).
 * Refreshes on session_start, turn_end, agent_settled, tool_execution_end (throttled)
 * and every 60s; `/afp` forces a refresh and prints the detailed breakdown.
 * Read-only: runs `arkcli usage plan --product agent-plan --format json`, consumes no model tokens.
 */

import type { ExtensionAPI, ExtensionContext } from "@earendil-works/pi-coding-agent";

const STATUS_KEY = "afp";
const REFRESH_INTERVAL_MS = 60_000;
const MIN_SPACING_MS = 8_000;
const EXEC_TIMEOUT_MS = 15_000;

const ARKCLI_ENV = {
	ARKCLI_NO_UPDATE_NOTIFIER: "1",
	ARKCLI_CALLER_TYPE: "ai_agent",
	ARKCLI_CALLER_NAME: "pi",
	ARKCLI_SKILL_NAME: "arkcli-usage",
};

const ARKCLI_ARGS = ["usage", "plan", "--product", "agent-plan", "--format", "json"];

interface Period {
	label: string;
	used?: number;
	total?: number;
	percent: number;
	reset_at?: string;
}

export interface AfpSummary {
	tier: string;
	fiveHour: Period | null;
	weekly: Period | null;
	monthly: Period | null;
	thresholds: { soft: number; hard: number; weeklySoft: number; weeklyHard: number };
	level: "ok" | "soft" | "hard";
	reasons: string[];
	fetchedAt: number;
}

function numEnv(name: string, fallback: number): number {
	const raw = process.env[name];
	if (raw === undefined) return fallback;
	const n = Number(raw);
	return Number.isFinite(n) ? n : fallback;
}

function thresholds() {
	return {
		soft: numEnv("AFP_SOFT", 75),
		hard: numEnv("AFP_HARD", 85),
		weeklySoft: numEnv("AFP_WEEKLY_SOFT", 88),
		weeklyHard: numEnv("AFP_WEEKLY_HARD", 95),
	};
}

function findPeriod(periods: Period[], label: string): Period | null {
	const p = periods.find((x) => x.label === label);
	return p ? { label: p.label, used: p.used, total: p.total, percent: p.percent, reset_at: p.reset_at } : null;
}

export function parseUsageJson(stdout: string, now = Date.now()): AfpSummary | null {
	let doc: any;
	try {
		doc = JSON.parse(stdout);
	} catch {
		return null;
	}
	const items: any[] = Array.isArray(doc?.items) ? doc.items : [];
	const item = items.find((x) => x?.product === "agent-plan" && x?.edition === "personal");
	if (!item || !Array.isArray(item.periods)) return null;

	const periods: Period[] = item.periods.map((p: any) => ({
		label: String(p?.label ?? ""),
		used: typeof p?.used === "number" ? p.used : undefined,
		total: typeof p?.total === "number" ? p.total : undefined,
		percent: typeof p?.percent === "number" ? p.percent : 0,
		reset_at: typeof p?.reset_at === "string" ? p.reset_at : undefined,
	}));

	const fiveHour = findPeriod(periods, "5h");
	const weekly = findPeriod(periods, "weekly");
	const monthly = findPeriod(periods, "monthly");
	const th = thresholds();
	const reasons: string[] = [];
	const isHard = (fiveHour !== null && fiveHour.percent >= th.hard) || (weekly !== null && weekly.percent >= th.weeklyHard);
	const isSoft = (fiveHour !== null && fiveHour.percent >= th.soft) || (weekly !== null && weekly.percent >= th.weeklySoft);
	if (fiveHour && fiveHour.percent >= th.hard) reasons.push("5h>=hard");
	else if (fiveHour && fiveHour.percent >= th.soft) reasons.push("5h>=soft");
	if (weekly && weekly.percent >= th.weeklyHard) reasons.push("weekly>=hard");
	else if (weekly && weekly.percent >= th.weeklySoft) reasons.push("weekly>=soft");

	return {
		tier: String(item.tier ?? "?"),
		fiveHour,
		weekly,
		monthly,
		thresholds: th,
		level: isHard ? "hard" : isSoft ? "soft" : "ok",
		reasons,
		fetchedAt: now,
	};
}

export function formatStatus(s: AfpSummary, fg: (color: string, text: string) => string): string {
	const p5 = s.fiveHour ? `${Math.floor(s.fiveHour.percent)}%` : "?";
	const wk = s.weekly ? `${Math.floor(s.weekly.percent)}%` : "?";
	const used5 = s.fiveHour && s.fiveHour.used !== undefined ? `(${Math.round(s.fiveHour.used)}/${s.fiveHour.total ?? "?"})` : "";
	const tag = s.level === "ok" ? "" : ` [${s.level}]`;
	const text = `AFP 5h ${p5}${used5} · wk ${wk}${tag}`;
	if (s.level === "hard") return fg("error", text);
	if (s.level === "soft") return fg("warning", text);
	return fg("accent", text);
}

export default function (pi: ExtensionAPI) {
	let latest: AfpSummary | null = null;
	let lastError: string | null = null;
	let lastAttempt = 0;
	let inFlight = false;
	let capturedCtx: ExtensionContext | null = null;
	let lastRendered: string | null = null;
	let timer: ReturnType<typeof setInterval> | null = null;
	let arkcliBin: string | null = null;

	async function resolveArkcli(): Promise<string | null> {
		if (arkcliBin) return arkcliBin;
		const candidates = [
			process.env.ARKCLI_BIN,
			`${process.env.HOME ?? ""}/.nvm/versions/node/${process.version}/bin/arkcli`,
			`${process.env.HOME ?? ""}/.nvm/versions/node/v23.11.1/bin/arkcli`,
			"/usr/local/bin/arkcli",
			"/opt/homebrew/bin/arkcli",
		].filter((x): x is string => Boolean(x));
		const fs = await import("node:fs");
		for (const c of candidates) {
			if (fs.existsSync(c)) {
				arkcliBin = c;
				return c;
			}
		}
		try {
			const which = await pi.exec("which", ["arkcli"], { timeout: 5000 });
			const first = (which.stdout ?? "").split("\n")[0]?.trim();
			if (which.code === 0 && first && fs.existsSync(first)) {
				arkcliBin = first;
				return first;
			}
		} catch {
			/* fall through */
		}
		arkcliBin = "arkcli";
		return arkcliBin;
	}

	function render(ctx: ExtensionContext): void {
		if (!ctx.hasUI) return;
		if (latest) {
			const text = formatStatus(latest, (color, t) => ctx.ui.theme.fg(color as any, t));
			if (text !== lastRendered) {
				lastRendered = text;
				ctx.ui.setStatus(STATUS_KEY, text);
			}
		} else {
			const text = ctx.ui.theme.fg("dim", lastError ? "AFP ? (query failed)" : "AFP …");
			if (text !== lastRendered) {
				lastRendered = text;
				ctx.ui.setStatus(STATUS_KEY, text);
			}
		}
	}

	async function refresh(ctx: ExtensionContext, force: boolean): Promise<AfpSummary | null> {
		capturedCtx = ctx;
		if (inFlight) return latest;
		const now = Date.now();
		if (!force && now - lastAttempt < MIN_SPACING_MS) return latest;
		inFlight = true;
		lastAttempt = now;
		try {
			const bin = (await resolveArkcli()) ?? "arkcli";
			const res = await pi.exec("env", [
				...Object.entries(ARKCLI_ENV).map(([k, v]) => `${k}=${v}`),
				bin,
				...ARKCLI_ARGS,
			], { timeout: EXEC_TIMEOUT_MS });
			if (res.code !== 0) {
				lastError = (res.stderr || `arkcli exit ${res.code}`).slice(0, 200);
			} else {
				const parsed = parseUsageJson(res.stdout);
				if (parsed) {
					latest = parsed;
					lastError = null;
				} else {
					lastError = "unexpected arkcli output";
				}
			}
		} catch (e: any) {
			lastError = String(e?.message ?? e).slice(0, 200);
		} finally {
			inFlight = false;
		}
		render(ctx);
		return latest;
	}

	pi.on("session_start", async (_event, ctx) => {
		capturedCtx = ctx;
		render(ctx);
		void refresh(ctx, true);
		if (timer === null) {
			timer = setInterval(() => {
				if (capturedCtx) void refresh(capturedCtx, false);
			}, REFRESH_INTERVAL_MS);
			(timer as any)?.unref?.();
		}
	});

	pi.on("turn_end", async (_event, ctx) => {
		void refresh(ctx, false);
	});

	pi.on("agent_settled", async (_event, ctx) => {
		void refresh(ctx, true);
	});

	pi.on("tool_execution_end", async (_event, ctx) => {
		void refresh(ctx, false);
	});

	pi.on("session_shutdown", async (_event, ctx) => {
		if (timer !== null) {
			clearInterval(timer);
			timer = null;
		}
		try {
			ctx.ui.setStatus(STATUS_KEY, undefined);
		} catch {
			/* ignore */
		}
		lastRendered = null;
	});

	pi.registerCommand("afp", {
		description: "Force-refresh Agent Plan AFP quota and show details",
		handler: async (_args, ctx) => {
			const s = await refresh(ctx, true);
			if (!s) {
				ctx.ui.notify(`AFP query failed: ${lastError ?? "unknown"}`, "error");
				return;
			}
			const pct = (p: Period | null) => (p ? `${p.percent.toFixed(2)}%` : "n/a");
			const amt = (p: Period | null) => (p ? `${p.used ?? "?"}/${p.total ?? "?"} AFP${p.reset_at ? `, reset ${p.reset_at}` : ""}` : "n/a");
			const lines = [
				`Agent Plan ${s.tier} — level ${s.level}${s.reasons.length ? ` (${s.reasons.join(", ")})` : ""}`,
				`5h: ${pct(s.fiveHour)} ${amt(s.fiveHour)}`,
				`weekly: ${pct(s.weekly)} ${amt(s.weekly)}`,
				`monthly: ${pct(s.monthly)} ${amt(s.monthly)}`,
				`thresholds: 5h soft ${s.thresholds.soft}% / hard ${s.thresholds.hard}%; weekly soft ${s.thresholds.weeklySoft}% / hard ${s.thresholds.weeklyHard}%`,
			];
			ctx.ui.notify(lines.join("\n"), s.level === "hard" ? "error" : s.level === "soft" ? "warning" : "info");
		},
	});
}
