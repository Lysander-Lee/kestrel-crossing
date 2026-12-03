import { Activity, Edit3, Loader2, Plus, Search } from "lucide-react";
import { EmptyCard } from "../components/EmptyCard";
import { FlagIcon } from "../components/RegionBadge";
import { StatusBadge } from "../components/StatusBadge";
import { Locale, translate } from "../i18n";
import {
  formatGroupLabel,
  formatRevision,
  getNodeGroups,
  getNodeRegions,
  getProtocolMeta,
  resolveCountryMeta,
  resolveRegionMeta,
} from "../lib/region";
import { NodeClassifyBy, NodeItem } from "../types/api";

interface NodesViewProps {
  nodes: NodeItem[];
  selectedNodeId: string | null;
  probingNodes: Record<string, boolean>;
  probingAll: boolean;
  query: string;
  classifyBy: NodeClassifyBy;
  groupFilter: string;
  regionFilter: string;
  lang: Locale;
  onQueryChange: (q: string) => void;
  onClassifyByChange: (mode: NodeClassifyBy) => void;
  onGroupFilterChange: (group: string) => void;
  onRegionFilterChange: (region: string) => void;
  onSelectNode: (id: string) => void;
  onProbeSingle: (id: string) => void;
  onProbeGroup: (groupName: string) => void;
  onProbeAll: () => void;
  onOpenNodeModal: (id: string | null) => void;
}

export function NodesView({
  nodes,
  selectedNodeId,
  probingNodes,
  probingAll,
  query,
  classifyBy,
  groupFilter,
  regionFilter,
  lang,
  onQueryChange,
  onClassifyByChange,
  onGroupFilterChange,
  onRegionFilterChange,
  onSelectNode,
  onProbeSingle,
  onProbeGroup,
  onProbeAll,
  onOpenNodeModal,
}: NodesViewProps) {
  if (!nodes.length) {
    return (
      <EmptyCard
        title={translate(lang, "nodes.empty")}
        actionLabel={translate(lang, "toolbar.addNode")}
        onAction={() => onOpenNodeModal(null)}
      />
    );
  }

  const groups = getNodeGroups(nodes);
  const regions = getNodeRegions(nodes, lang);
  const activeGroupFilter =
    groupFilter !== "all" && !groups.some((g) => g.name === groupFilter) ? "all" : groupFilter;
  const activeRegionFilter =
    regionFilter !== "all" && !regions.some((r) => r.key === regionFilter) ? "all" : regionFilter;

  const q = query.trim().toLowerCase();
  const filtered = nodes.filter((n) => {
    const grp = (n.group || "").trim() || "未分组";
    const regKey = resolveCountryMeta(n.region, n.countryCode, lang).key;
    const filterOk =
      classifyBy === "region"
        ? activeRegionFilter === "all" || regKey === activeRegionFilter
        : activeGroupFilter === "all" || grp === activeGroupFilter;
    const regionLabel = resolveRegionMeta(n.region, n.countryCode, lang).label.toLowerCase();
    const queryOk =
      !q ||
      n.name.toLowerCase().includes(q) ||
      n.region.toLowerCase().includes(q) ||
      regionLabel.includes(q) ||
      n.provider.toLowerCase().includes(q) ||
      grp.toLowerCase().includes(q) ||
      formatGroupLabel(grp, lang).toLowerCase().includes(q) ||
      n.ip.toLowerCase().includes(q);
    return filterOk && queryOk;
  });

  const drawerOpen = Boolean(selectedNodeId);

  const renderNodeRow = (n: NodeItem) => {
    const selected = selectedNodeId === n.id;
    const probing = Boolean(probingNodes[n.id]);
    const grp = formatGroupLabel(n.group, lang);
    const pMeta = getProtocolMeta(n.protocol);
    const regMeta = resolveRegionMeta(n.region, n.countryCode, lang);

    return (
      <tr
        key={n.id}
        onClick={() => onSelectNode(n.id)}
        className="cursor-pointer transition-colors"
        style={{ background: selected ? "var(--accent-soft)" : "transparent" }}
      >
        <td className="py-3 pl-3.5 pr-2 max-w-[220px]">
          <div className="flex items-center gap-1.5 whitespace-nowrap min-w-0">
            <span className="font-medium truncate">{n.name}</span>
            <span
              className="text-[10px] px-1.5 py-0.5 rounded font-semibold shrink-0"
              style={{ background: pMeta.bg, color: pMeta.color }}
            >
              {pMeta.short}
            </span>
            <span
              className="text-[10.5px] px-1.5 py-0.5 rounded font-medium max-w-[64px] truncate shrink-0"
              style={{ background: "var(--badge-bg)", color: "var(--muted-foreground)" }}
            >
              {grp}
            </span>
            {n.remoteDrift?.hasDrift ? (
              <span
                className="text-[10px] px-1.5 py-0.5 rounded font-semibold shrink-0"
                style={{
                  background: n.remoteDrift.serverKeyChanged
                    ? "color-mix(in srgb, var(--danger) 14%, transparent)"
                    : "var(--warn-bg)",
                  color: n.remoteDrift.serverKeyChanged ? "var(--danger)" : "var(--warn)",
                }}
              >
                {translate(
                  lang,
                  n.remoteDrift.serverKeyChanged ? "nodes.badgeKeyChanged" : "nodes.badgeDrift"
                )}
              </span>
            ) : (n.otherControllerCount ?? 0) > 0 ? (
              <span
                className="text-[10px] px-1.5 py-0.5 rounded font-medium shrink-0"
                style={{ background: "var(--accent-soft)", color: "var(--accent)" }}
              >
                {translate(lang, "nodes.badgeShared")}
              </span>
            ) : null}
          </div>
          <div className="text-[11px] flex items-center gap-1.5 whitespace-nowrap min-w-0" style={{ color: "var(--muted-foreground)" }}>
            <FlagIcon code={regMeta.code} />
            <span className="truncate">
              {n.provider} · {regMeta.label}
            </span>
          </div>
        </td>
        <td className="py-3 px-2 whitespace-nowrap">
          <StatusBadge status={n.status} isProbing={probing} lang={lang} />
        </td>
        <td className={`py-3 px-2 mono text-[12px] whitespace-nowrap ${drawerOpen ? "hidden xl:table-cell" : ""}`}>
          {n.ip}:{n.port}
        </td>
        <td className="py-3 px-2 whitespace-nowrap">
          {n.latencyMs !== null && n.bandwidthMbps !== null ? (
            <>
              <div className="tabular-nums font-medium">{n.latencyMs} ms</div>
              <div className="text-[11px] tabular-nums" style={{ color: "var(--tertiary-foreground)" }}>
                {n.bandwidthMbps.toFixed(1)} Mbps
              </div>
            </>
          ) : (
            <span className="tabular-nums" style={{ color: "var(--tertiary-foreground)" }}>
              --
            </span>
          )}
        </td>
        <td
          className={`py-3 px-2 mono text-[12px] whitespace-nowrap ${drawerOpen ? "hidden xl:table-cell" : ""}`}
          style={{ color: "var(--muted-foreground)" }}
        >
          {formatRevision(n.revision)}
        </td>
        <td className="py-3 pl-2 pr-3.5 text-right whitespace-nowrap">
          <div className="inline-flex items-center gap-1">
            <button
              type="button"
              onClick={(e) => {
                e.stopPropagation();
                onProbeSingle(n.id);
              }}
              title={translate(lang, "nodes.action.probe")}
              aria-label={translate(lang, "nodes.action.probe")}
              className="icon-btn-sm btn-spring"
              style={{ color: "var(--accent)" }}
            >
              {probing ? <Loader2 className="w-3.5 h-3.5 spin-slow" /> : <Activity className="w-3.5 h-3.5" />}
            </button>
            <button
              type="button"
              onClick={(e) => {
                e.stopPropagation();
                onOpenNodeModal(n.id);
              }}
              title={translate(lang, "nodes.action.edit")}
              aria-label={translate(lang, "nodes.action.edit")}
              className="icon-btn-sm btn-spring"
            >
              <Edit3 className="w-3.5 h-3.5" />
            </button>
          </div>
        </td>
      </tr>
    );
  };

  const renderGroupedRows = () => {
    if (!filtered.length) {
      return (
        <tr>
          <td colSpan={6} className="py-10 text-center text-[12px]" style={{ color: "var(--muted-foreground)" }}>
            {translate(lang, "nodes.noMatch")}
          </td>
        </tr>
      );
    }

    if (classifyBy === "flat") {
      return filtered.map(renderNodeRow);
    }

    if (classifyBy === "region") {
      return regions.flatMap((r) => {
        const members = filtered.filter((n) => resolveCountryMeta(n.region, n.countryCode, lang).key === r.key);
        if (!members.length) return [];
        return [
          <tr key={`reg-${r.key}`} style={{ background: "var(--hover)" }}>
            <td colSpan={6} className="py-2 px-4">
              <div className="flex items-center justify-between gap-2 text-[11.5px]">
                <div className="flex items-center gap-2">
                  <FlagIcon code={r.code} />
                  <span className="font-semibold" style={{ color: "var(--foreground)" }}>
                    {r.label}
                  </span>
                  <span className="tabular-nums font-medium" style={{ color: "var(--muted-foreground)" }}>
                    {translate(lang, "nodes.unitCount", { count: members.length })}
                  </span>
                </div>
              </div>
            </td>
          </tr>,
          ...members.map(renderNodeRow),
        ];
      });
    }

    return groups.flatMap((g) => {
      const members = filtered.filter((n) => ((n.group || "").trim() || "未分组") === g.name);
      if (!members.length) return [];
      return [
        <tr key={`grp-${g.name}`} style={{ background: "var(--hover)" }}>
          <td colSpan={6} className="py-2 px-4">
            <div className="flex items-center justify-between gap-2 text-[11.5px]">
              <div className="flex items-center gap-2">
                <span className="font-semibold" style={{ color: "var(--foreground)" }}>
                  {formatGroupLabel(g.name, lang)}
                </span>
                <span className="tabular-nums font-medium" style={{ color: "var(--muted-foreground)" }}>
                  {translate(lang, "nodes.unitCount", { count: members.length })}
                </span>
              </div>
              <button
                type="button"
                onClick={() => onProbeGroup(g.name)}
                title={translate(lang, "nodes.probeGroupTitle")}
                aria-label={translate(lang, "nodes.probeGroupTitle")}
                className="icon-btn-sm btn-spring"
                style={{ color: "var(--accent)" }}
              >
                <Activity className="w-3.5 h-3.5" />
              </button>
            </div>
          </td>
        </tr>,
        ...members.map(renderNodeRow),
      ];
    });
  };

  return (
    <>
      <div className="space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2.5">
          <div className="relative flex-1 min-w-[160px] max-w-[230px]">
            <span
              className="absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
              style={{ color: "var(--tertiary-foreground)" }}
            >
              <Search className="w-3.5 h-3.5" />
            </span>
            <input
              type="search"
              value={query}
              onChange={(e) => onQueryChange(e.target.value)}
              placeholder={translate(lang, "nodes.searchPlaceholder")}
              className="field-input pl-8"
            />
          </div>
          <div className="flex items-center gap-2 shrink-0">
            <div
              className="inline-flex items-center rounded-lg border p-0.5 gap-0.5"
              style={{ background: "var(--card)", borderColor: "var(--border)" }}
            >
              {(["group", "region", "flat"] as const).map((mode) => {
                const active = classifyBy === mode;
                return (
                  <button
                    key={mode}
                    type="button"
                    onClick={() => onClassifyByChange(mode)}
                    className="px-2.5 py-1 rounded-md text-[11.5px] font-medium btn-spring whitespace-nowrap"
                    style={{
                      background: active ? "var(--foreground)" : "transparent",
                      color: active ? "var(--background)" : "var(--muted-foreground)",
                    }}
                  >
                    {translate(lang, `nodes.classify.${mode}`)}
                  </button>
                );
              })}
            </div>
            <button
              type="button"
              onClick={onProbeAll}
              className="icon-btn btn-spring"
              title={translate(lang, "nodes.probeViewTitle")}
              aria-label={translate(lang, "nodes.probeViewTitle")}
              style={{ color: "var(--accent)" }}
            >
              {probingAll ? <Loader2 className="w-3.5 h-3.5 spin-slow" /> : <Activity className="w-3.5 h-3.5" />}
            </button>
            <button
              type="button"
              onClick={() => onOpenNodeModal(null)}
              className="icon-btn btn-spring"
              title={translate(lang, "toolbar.addNode")}
              aria-label={translate(lang, "toolbar.addNode")}
            >
              <Plus className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          {classifyBy === "region" ? (
            <>
              <button
                type="button"
                onClick={() => onRegionFilterChange("all")}
                className="btn-spring px-2.5 py-1 rounded-full text-[11.5px] font-medium border inline-flex items-center gap-1.5"
                style={{
                  background: activeRegionFilter === "all" ? "var(--foreground)" : "var(--card)",
                  color: activeRegionFilter === "all" ? "var(--background)" : "var(--body-foreground)",
                  borderColor: activeRegionFilter === "all" ? "var(--foreground)" : "var(--border)",
                }}
              >
                <span>{translate(lang, "nodes.filterAllRegions")}</span>
                <span className="tabular-nums text-[10.5px] opacity-75">{nodes.length}</span>
              </button>
              {regions.map((r) => {
                const active = activeRegionFilter === r.key;
                return (
                  <button
                    key={r.key}
                    type="button"
                    onClick={() => onRegionFilterChange(r.key)}
                    className="btn-spring px-2.5 py-1 rounded-full text-[11.5px] font-medium border inline-flex items-center gap-1.5"
                    style={{
                      background: active ? "var(--foreground)" : "var(--card)",
                      color: active ? "var(--background)" : "var(--body-foreground)",
                      borderColor: active ? "var(--foreground)" : "var(--border)",
                    }}
                  >
                    <FlagIcon code={r.code} />
                    <span>{r.label}</span>
                    <span className="tabular-nums text-[10.5px] opacity-75">{r.count}</span>
                  </button>
                );
              })}
            </>
          ) : (
            <>
              <button
                type="button"
                onClick={() => onGroupFilterChange("all")}
                className="btn-spring px-2.5 py-1 rounded-full text-[11.5px] font-medium border inline-flex items-center gap-1.5"
                style={{
                  background: activeGroupFilter === "all" ? "var(--foreground)" : "var(--card)",
                  color: activeGroupFilter === "all" ? "var(--background)" : "var(--body-foreground)",
                  borderColor: activeGroupFilter === "all" ? "var(--foreground)" : "var(--border)",
                }}
              >
                <span>{translate(lang, "nodes.filterAll")}</span>
                <span className="tabular-nums text-[10.5px] opacity-75">{nodes.length}</span>
              </button>
              {groups.map((g) => {
                const active = activeGroupFilter === g.name;
                return (
                  <button
                    key={g.name}
                    type="button"
                    onClick={() => onGroupFilterChange(g.name)}
                    className="btn-spring px-2.5 py-1 rounded-full text-[11.5px] font-medium border inline-flex items-center gap-1.5"
                    style={{
                      background: active ? "var(--foreground)" : "var(--card)",
                      color: active ? "var(--background)" : "var(--body-foreground)",
                      borderColor: active ? "var(--foreground)" : "var(--border)",
                    }}
                  >
                    <span>{formatGroupLabel(g.name, lang)}</span>
                    <span className="tabular-nums text-[10.5px] opacity-75">{g.count}</span>
                  </button>
                );
              })}
            </>
          )}
        </div>
      </div>

      <div className="panel-surface rounded-2xl overflow-x-auto w-0 min-w-full">
        <table className="w-full text-left border-collapse">
          <thead>
            <tr
              className="border-b text-[11.5px] font-medium whitespace-nowrap"
              style={{ borderColor: "var(--border)", color: "var(--muted-foreground)" }}
            >
              <th className="py-2.5 pl-3.5 pr-2">{translate(lang, "nodes.col.node")}</th>
              <th className="py-2.5 px-2">{translate(lang, "nodes.col.status")}</th>
              <th className={`py-2.5 px-2 ${drawerOpen ? "hidden xl:table-cell" : ""}`}>{translate(lang, "nodes.col.endpoint")}</th>
              <th className="py-2.5 px-2">{translate(lang, "nodes.col.perf")}</th>
              <th className={`py-2.5 px-2 ${drawerOpen ? "hidden xl:table-cell" : ""}`}>{translate(lang, "nodes.col.revision")}</th>
              <th className="py-2.5 pl-2 pr-3.5 text-right">{translate(lang, "nodes.col.actions")}</th>
            </tr>
          </thead>
          <tbody className="divide-y text-[12.5px]" style={{ borderColor: "var(--border)" }}>
            {renderGroupedRows()}
          </tbody>
        </table>
      </div>
    </>
  );
}
