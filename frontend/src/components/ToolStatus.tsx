import type { LucideIcon } from "lucide-react";
import { Bot, Cpu, Sparkles, Terminal, XCircle, Zap } from "lucide-react";
import { api } from "../api";
import { usePoll } from "./ui";

interface StatusItem {
  key: string;
  label: string;
  state: "online" | "offline" | "bad";
  icon: LucideIcon;
  title: string;
  detail: string;
  dot: "green" | "slate" | "red";
}

function StatusItemPill({ item, showLabel }: { item: StatusItem; showLabel: boolean }) {
  const Icon = item.icon;
  return (
    <div
      className={`status-badge status-btn-${item.key} ${item.state}`}
      tabIndex={0}
      aria-label={`${item.title}: ${item.detail}`}
    >
      <Icon size={14} strokeWidth={2.1} aria-hidden />
      {showLabel && <span className="status-label">{item.label}</span>}
      <div className="status-tooltip" role="tooltip">
        <div className="status-tooltip-header">
          <span className={`status-tooltip-dot dot-${item.dot}`} />
          <span className="status-tooltip-title">{item.title}</span>
        </div>
        <span className="status-tooltip-sub">{item.detail}</span>
      </div>
    </div>
  );
}

/** Compact, read-only topbar strip showing live AI/ZAP/cURL availability with hover details. */
export function ToolStatusGroup({ compact = true, showLabels = true }: { compact?: boolean; showLabels?: boolean }) {
  const { data, error } = usePoll(api.health, [], () => true, 15000);

  if (error) {
    return (
      <div className={`tool-status-group ${compact ? "compact" : ""}`} role="region" aria-label="System Tools & AI Status">
        <StatusItemPill
          showLabel={showLabels}
          item={{
            key: "backend",
            label: "Offline",
            state: "bad",
            icon: XCircle,
            title: "Backend Offline",
            detail: "Server unreachable",
            dot: "red",
          }}
        />
      </div>
    );
  }

  if (!data) {
    return (
      <div className={`tool-status-group ${compact ? "compact" : ""}`} role="region" aria-label="System Tools & AI Status">
        <div className="status-badge status-badge-loading" aria-label="Checking tools">
          <Cpu size={14} className="spin" aria-hidden />
        </div>
      </div>
    );
  }

  const zapOk = data.zap !== "unreachable";
  const isDeepSeek = data.ai_mode === "deepseek";

  const items: StatusItem[] = [
    {
      key: "ai",
      label: isDeepSeek ? "AI" : "Rules",
      state: "online",
      icon: isDeepSeek ? Bot : Sparkles,
      title: isDeepSeek ? "AI Supported" : "Rules Active",
      detail: isDeepSeek ? (data.ai_model || "DeepSeek LLM") : "Heuristic Engine",
      dot: "green",
    },
    {
      key: "zap",
      label: "ZAP",
      state: zapOk ? "online" : "offline",
      icon: Zap,
      title: zapOk ? "ZAP Active" : "ZAP Inactive",
      detail: zapOk ? data.zap : "Not connected",
      dot: zapOk ? "green" : "slate",
    },
    {
      key: "curl",
      label: "cURL",
      state: data.curl ? "online" : "offline",
      icon: Terminal,
      title: data.curl ? "cURL Active" : "cURL Inactive",
      detail: data.curl ? "Probing ready" : "Executable missing",
      dot: data.curl ? "green" : "slate",
    },
  ];

  return (
    <div className={`tool-status-group ${compact ? "compact" : ""}`} role="region" aria-label="System Tools & AI Status">
      {items.map((item) => (
        <StatusItemPill key={item.key} item={item} showLabel={showLabels} />
      ))}
    </div>
  );
}
