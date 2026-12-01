import { Locale, translate } from "../i18n";
import { NodeItem } from "../types/api";

export const PRESET_GROUPS = ["主力", "流媒体", "备用", "实验"];

const REGION_PRESETS: Record<string, { code: string; zh: string; en: string }> = {
  "ap-southeast-1": { code: "SG", zh: "新加坡", en: "Singapore" },
  "ap-northeast-1": { code: "JP", zh: "日本 · 东京", en: "Japan · Tokyo" },
  "ap-northeast-3": { code: "JP", zh: "日本 · 大阪", en: "Japan · Osaka" },
  "ap-east-1": { code: "HK", zh: "中国香港", en: "Hong Kong" },
  "eu-central": { code: "DE", zh: "德国 · 法兰克福", en: "Germany · Frankfurt" },
  "eu-central-1": { code: "DE", zh: "德国 · 法兰克福", en: "Germany · Frankfurt" },
  "eu-west-2": { code: "GB", zh: "英国 · 伦敦", en: "United Kingdom · London" },
  "us-west-1": { code: "US", zh: "美国 · 硅谷", en: "United States · Silicon Valley" },
  "us-west-2": { code: "US", zh: "美国 · 美西", en: "United States · US West" },
  "us-east-1": { code: "US", zh: "美国 · 美东", en: "United States · US East" },
  "local-test": { code: "XX", zh: "本地测试", en: "Local Test" },
  "本地测试": { code: "XX", zh: "本地测试", en: "Local Test" },
  "local test": { code: "XX", zh: "本地测试", en: "Local Test" },
};

const REGION_NAME_PAIRS: Array<[string, string]> = [
  ["美国", "United States"], ["美国", "USA"], ["新加坡", "Singapore"],
  ["日本", "Japan"], ["中国香港", "Hong Kong"], ["香港", "Hong Kong"],
  ["中国台湾", "Taiwan"], ["台湾", "Taiwan"], ["德国", "Germany"],
  ["英国", "United Kingdom"], ["韩国", "South Korea"], ["韩国", "Korea"],
  ["澳大利亚", "Australia"], ["加拿大", "Canada"], ["荷兰", "Netherlands"],
  ["法国", "France"], ["瑞士", "Switzerland"], ["中国大陆", "China"],
  ["中国", "China"], ["俄罗斯", "Russia"], ["印度", "India"],
  ["本地测试", "Local Test"], ["未知地区", "Unknown Region"],
  ["达尔斯", "The Dalles"], ["硅谷", "Silicon Valley"], ["圣何塞", "San Jose"],
  ["山景城", "Mountain View"], ["洛杉矶", "Los Angeles"], ["西雅图", "Seattle"],
  ["纽约", "New York"], ["阿什本", "Ashburn"], ["达拉斯", "Dallas"],
  ["芝加哥", "Chicago"], ["迈阿密", "Miami"], ["凤凰城", "Phoenix"],
  ["康瑟尔布拉夫斯", "Council Bluffs"], ["美西", "US West"], ["美东", "US East"],
  ["东京", "Tokyo"], ["大阪", "Osaka"], ["台北", "Taipei"],
  ["首尔", "Seoul"], ["法兰克福", "Frankfurt"], ["伦敦", "London"],
  ["悉尼", "Sydney"], ["墨尔本", "Melbourne"], ["多伦多", "Toronto"],
  ["温哥华", "Vancouver"], ["阿姆斯特丹", "Amsterdam"], ["巴黎", "Paris"],
  ["苏黎世", "Zurich"], ["莫斯科", "Moscow"], ["孟买", "Mumbai"],
  ["杭州", "Hangzhou"], ["上海", "Shanghai"], ["北京", "Beijing"],
  ["深圳", "Shenzhen"], ["广州", "Guangzhou"],
];

const REGION_ZH_BY_EN: Record<string, string> = {};
const REGION_EN_BY_ZH: Record<string, string> = {};
for (const [zh, en] of REGION_NAME_PAIRS) {
  if (!REGION_ZH_BY_EN[en.toLowerCase()]) REGION_ZH_BY_EN[en.toLowerCase()] = zh;
  if (!REGION_EN_BY_ZH[zh]) REGION_EN_BY_ZH[zh] = en;
}

const REGION_KEYWORD_CODES: Array<[string, string]> = [
  ["新加坡", "SG"], ["singapore", "SG"],
  ["日本", "JP"], ["东京", "JP"], ["大阪", "JP"], ["tokyo", "JP"], ["osaka", "JP"], ["japan", "JP"],
  ["香港", "HK"], ["hong kong", "HK"], ["hongkong", "HK"],
  ["台湾", "TW"], ["台北", "TW"], ["taiwan", "TW"], ["taipei", "TW"],
  ["美国", "US"], ["美西", "US"], ["美东", "US"], ["洛杉矶", "US"], ["硅谷", "US"], ["圣何塞", "US"], ["山景城", "US"], ["西雅图", "US"], ["纽约", "US"], ["united states", "US"], ["los angeles", "US"], ["san jose", "US"], ["mountain view", "US"],
  ["德国", "DE"], ["欧洲", "DE"], ["法兰克福", "DE"], ["germany", "DE"], ["frankfurt", "DE"],
  ["英国", "GB"], ["伦敦", "GB"], ["united kingdom", "GB"], ["london", "GB"],
  ["韩国", "KR"], ["首尔", "KR"], ["korea", "KR"], ["seoul", "KR"],
  ["澳大利亚", "AU"], ["悉尼", "AU"], ["墨尔本", "AU"], ["australia", "AU"], ["sydney", "AU"], ["melbourne", "AU"],
  ["加拿大", "CA"], ["多伦多", "CA"], ["温哥华", "CA"], ["canada", "CA"], ["toronto", "CA"], ["vancouver", "CA"],
  ["荷兰", "NL"], ["阿姆斯特丹", "NL"], ["netherlands", "NL"], ["amsterdam", "NL"],
  ["法国", "FR"], ["巴黎", "FR"], ["france", "FR"], ["paris", "FR"],
  ["瑞士", "CH"], ["苏黎世", "CH"], ["switzerland", "CH"], ["zurich", "CH"],
  ["中国大陆", "CN"], ["杭州", "CN"], ["上海", "CN"], ["北京", "CN"], ["深圳", "CN"], ["广州", "CN"], ["china", "CN"], ["hangzhou", "CN"],
  ["俄罗斯", "RU"], ["莫斯科", "RU"], ["russia", "RU"], ["moscow", "RU"],
  ["印度", "IN"], ["孟买", "IN"], ["india", "IN"], ["mumbai", "IN"],
];

const regionDisplayCache: Record<string, string> = {};

function normalizeZhRegionName(text: string): string {
  if (!text) return "";
  if (text === "中国香港特别行政区" || text === "香港特别行政区") return "中国香港";
  if (text === "中国澳门特别行政区" || text === "澳门特别行政区") return "中国澳门";
  if (text === "中国台湾地区") return "中国台湾";
  return text;
}

function getRegionDisplayName(cc: string, lang: Locale): string {
  if (!cc || cc === "XX" || !/^[A-Z]{2}$/.test(cc) || typeof Intl === "undefined" || !Intl.DisplayNames) {
    return "";
  }
  const key = `${lang}:${cc}`;
  if (key in regionDisplayCache) return regionDisplayCache[key];
  try {
    const dn = new Intl.DisplayNames([lang], { type: "region" });
    const raw = dn.of(cc) || "";
    const val = lang === "zh-CN" ? normalizeZhRegionName(raw) : raw;
    regionDisplayCache[key] = val;
    return val;
  } catch {
    regionDisplayCache[key] = "";
    return "";
  }
}

function localizeRegionPart(part: string, lang: Locale): string {
  const s = (part || "").trim();
  if (!s) return "";
  if (lang === "en-US") return REGION_EN_BY_ZH[s] || s;
  return REGION_ZH_BY_EN[s.toLowerCase()] || normalizeZhRegionName(s);
}

export function resolveRegionMeta(
  region: string | undefined,
  codeHint: string | undefined,
  lang: Locale
): { code: string; label: string } {
  const isEn = lang === "en-US";
  const r = (region || "").trim();
  if (!r) {
    return { code: (codeHint || "").trim().toUpperCase() || "XX", label: translate(lang, "common.unknownRegion") };
  }
  const preset = REGION_PRESETS[r] || REGION_PRESETS[r.toLowerCase()];
  if (preset) {
    return { code: codeHint || preset.code, label: isEn ? preset.en : preset.zh };
  }
  const low = r.toLowerCase();
  let code = (codeHint || "").trim().toUpperCase();
  if (!code || code === "XX") {
    for (const [kw, cc] of REGION_KEYWORD_CODES) {
      if (r.includes(kw) || low.includes(kw)) {
        code = cc;
        break;
      }
    }
  }
  const parts = r.split(/\s*·\s*/).map((p) => localizeRegionPart(p, lang)).filter(Boolean);
  if (parts.length && code && code !== "XX") {
    const countryLocalized = getRegionDisplayName(code, lang);
    if (countryLocalized && parts[0].toLowerCase() === r.split(/\s*·\s*/)[0].trim().toLowerCase()) {
      if (
        (lang === "zh-CN" && !REGION_ZH_BY_EN[parts[0].toLowerCase()] && /^[A-Za-z\s]+$/.test(parts[0])) ||
        (lang === "en-US" && !REGION_EN_BY_ZH[parts[0]] && /[\u4e00-\u9fff]/.test(parts[0]))
      ) {
        parts[0] = countryLocalized;
      }
    }
  }
  const deduped: string[] = [];
  for (const p of parts) {
    if (!deduped.length || deduped[deduped.length - 1].toLowerCase() !== p.toLowerCase()) {
      deduped.push(p);
    }
  }
  return { code: code || "XX", label: deduped.join(" · ") || translate(lang, "common.unknownRegion") };
}

export function resolveCountryMeta(
  region: string | undefined,
  codeHint: string | undefined,
  lang: Locale
): { key: string; code: string; label: string } {
  const meta = resolveRegionMeta(region, codeHint, lang);
  if (meta.code && meta.code !== "XX" && /^[A-Z]{2}$/.test(meta.code)) {
    const label = getRegionDisplayName(meta.code, lang) || meta.label.split(/\s*·\s*/)[0] || meta.code;
    return { key: meta.code, code: meta.code, label };
  }
  const raw = (region || "").trim() || "未知地区";
  return { key: raw, code: meta.code || "XX", label: meta.label };
}

const GROUP_EN_MAP: Record<string, string> = {
  主力: "Primary",
  流媒体: "Streaming",
  备用: "Backup",
  实验: "Lab",
};

export function formatGroupLabel(group: string | undefined, lang: Locale): string {
  const g = (group || "").trim();
  if (!g || g === "未分组") return translate(lang, "common.ungrouped");
  if (lang === "en-US" && GROUP_EN_MAP[g]) return GROUP_EN_MAP[g];
  return g;
}

export function formatRelativeTimeLabel(raw: string | undefined, lang: Locale): string {
  const s = (raw || "").trim();
  if (!s) return "--";
  if (lang !== "en-US") return s;
  if (s === "刚刚") return translate(lang, "common.justNow");
  if (s === "刚刚收敛") return "Just converged";
  if (s === "待下线确认") return "Awaiting teardown";
  if (s === "未测速") return translate(lang, "common.notProbed");
  if (s === "尚未观测") return translate(lang, "common.notObserved");
  if (s === "已吊销") return translate(lang, "devices.revoked");
  if (s === "已签发独立凭据") return "Credential issued";
  const sec = s.match(/^(\d+)\s*秒前$/);
  if (sec) return `${sec[1]}s ago`;
  const min = s.match(/^(\d+)\s*分钟前$/);
  if (min) return `${min[1]}m ago`;
  const hr = s.match(/^(\d+)\s*小时前$/);
  if (hr) return `${hr[1]}h ago`;
  if (s.startsWith("昨日 ")) return `Yesterday ${s.slice(3)}`;
  return s;
}

export function formatObservedTime(
  raw: string | undefined,
  lang: Locale
): { label: string; title?: string } {
  const s = (raw || "").trim();
  if (!s) return { label: "--" };
  if (/^\d{10,13}$/.test(s)) {
    const ms = s.length >= 13 ? Number(s) : Number(s) * 1000;
    const d = new Date(ms);
    if (!Number.isNaN(d.getTime())) {
      const pad = (n: number) => String(n).padStart(2, "0");
      const yyyy = d.getFullYear();
      const mm = pad(d.getMonth() + 1);
      const dd = pad(d.getDate());
      const hh = pad(d.getHours());
      const mi = pad(d.getMinutes());
      const ss = pad(d.getSeconds());
      const title = `${yyyy}-${mm}-${dd} ${hh}:${mi}:${ss}`;
      const diffSec = Math.floor((Date.now() - ms) / 1000);
      let label: string;
      if (diffSec >= 0 && diffSec < 60) {
        label = translate(lang, "common.justNow");
      } else if (diffSec >= 60 && diffSec < 3600) {
        const mins = Math.floor(diffSec / 60);
        label = lang === "en-US" ? `${mins}m ago` : `${mins} 分钟前`;
      } else if (diffSec >= 3600 && diffSec < 86400) {
        const hrs = Math.floor(diffSec / 3600);
        label = lang === "en-US" ? `${hrs}h ago` : `${hrs} 小时前`;
      } else {
        label = `${mm}-${dd} ${hh}:${mi}`;
      }
      return { label, title };
    }
  }
  return { label: formatRelativeTimeLabel(s, lang) };
}

export function getNodeGroups(nodes: NodeItem[]): Array<{ name: string; count: number }> {
  const counts: Record<string, number> = {};
  for (const n of nodes) {
    const g = (n.group || "").trim() || "未分组";
    counts[g] = (counts[g] || 0) + 1;
  }
  const names = Object.keys(counts).sort((a, b) => {
    const ia = PRESET_GROUPS.indexOf(a);
    const ib = PRESET_GROUPS.indexOf(b);
    if (ia !== -1 && ib !== -1) return ia - ib;
    if (ia !== -1) return -1;
    if (ib !== -1) return 1;
    if (a === "未分组") return 1;
    if (b === "未分组") return -1;
    return a.localeCompare(b, "zh-CN");
  });
  return names.map((name) => ({ name, count: counts[name] }));
}

export function getNodeRegions(
  nodes: NodeItem[],
  lang: Locale
): Array<{ key: string; code: string; label: string; count: number }> {
  const buckets: Record<string, { key: string; code: string; label: string; count: number }> = {};
  for (const n of nodes) {
    const c = resolveCountryMeta(n.region, n.countryCode, lang);
    if (!buckets[c.key]) {
      buckets[c.key] = { key: c.key, code: c.code, label: c.label, count: 0 };
    }
    buckets[c.key].count += 1;
  }
  return Object.values(buckets).sort((a, b) => a.label.localeCompare(b.label, lang));
}

export function formatRevision(rev: number | string | undefined): string {
  if (typeof rev === "number") return `r${rev}`;
  const s = String(rev ?? "").trim();
  if (!s) return "r1";
  return /^\d+$/.test(s) ? `r${s}` : s;
}

export function formatBytes(bytes: number | undefined): string {
  const n = Number(bytes) || 0;
  if (!n) return "";
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(1)} MB`;
}

export const PROTOCOL_BADGES: Record<string, { short: string; full: string; color: string; bg: string }> = {
  "vless-reality": { short: "Reality", full: "VLESS + Reality", color: "var(--accent)", bg: "var(--accent-soft)" },
  hysteria2: { short: "Hy2", full: "Hysteria2", color: "#7c3aed", bg: "rgba(124, 58, 237, 0.10)" },
  wireguard: { short: "WG", full: "WireGuard", color: "var(--muted-foreground)", bg: "var(--badge-bg)" },
};

export function getProtocolMeta(proto: string | undefined) {
  return PROTOCOL_BADGES[proto || "wireguard"] || PROTOCOL_BADGES.wireguard;
}
