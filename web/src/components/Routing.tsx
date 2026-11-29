// Outbounds and routing of a profile: the cards, the WARP and Psiphon
// dialogs, outbound tests, the default route (with automatic failover) and
// the rules.
import {
  ActionIcon,
  Alert,
  Badge,
  Box,
  Button,
  Card,
  Checkbox,
  Group,
  Loader,
  Menu,
  Modal,
  ScrollArea,
  SegmentedControl,
  Select,
  SimpleGrid,
  Stack,
  Switch,
  Text,
  Textarea,
  TextInput,
  Tooltip,
  MultiSelect,
} from "@mantine/core";
import { useDebouncedValue, useMediaQuery } from "@mantine/hooks";
import {
  IconActivityHeartbeat,
  IconArrowDown,
  IconArrowNarrowLeft,
  IconArrowNarrowRight,
  IconArrowUp,
  IconBolt,
  IconCloud,
  IconDots,
  IconEdit,
  IconLink,
  IconPlus,
  IconShieldHalf,
  IconShieldOff,
  IconStar,
  IconTrash,
  IconWand,
} from "@tabler/icons-react";
import { useQuery } from "@tanstack/react-query";
import { useState, type ReactNode } from "react";
import { get, post } from "../lib/api";
import { errorText } from "../lib/errors";
import { useI18n } from "../lib/i18n";
import { useAction } from "../lib/queries";
import type { Asset, List, Node, User } from "../lib/types";
import {
  MultiF,
  SelectF,
  TagsF,
  TextF,
  getPath,
  setPath,
  type Json,
} from "./form/bind";

export const PRIVATE_RANGES = [
  "0.0.0.0/8",
  "10.0.0.0/8",
  "100.64.0.0/10",
  "127.0.0.0/8",
  "169.254.0.0/16",
  "172.16.0.0/12",
  "192.168.0.0/16",
  "fc00::/7",
  "fe80::/10",
  "::1/128",
];

export const NEW_CONFIG: Json = {
  log: { loglevel: "warning" },
  inbounds: [],
  outbounds: [
    { protocol: "freedom", tag: "direct" },
    { protocol: "blackhole", tag: "block" },
  ],
  routing: {
    domainStrategy: "AsIs",
    rules: [
      {
        type: "field",
        ruleTag: "block-private",
        ip: PRIVATE_RANGES,
        outboundTag: "block",
      },
    ],
  },
};

interface Preset {
  key: string;
  fa: string;
  en: string;
  needs?: string[];
  rule: Json;
}
const PRESETS: Preset[] = [
  {
    key: "block-private",
    fa: "مسدود کردن IPهای داخلی",
    en: "Block private addresses",
    rule: { ip: PRIVATE_RANGES, outboundTag: "block" },
  },
  {
    key: "block-bittorrent",
    fa: "مسدود کردن تورنت",
    en: "Block BitTorrent",
    rule: { protocol: ["bittorrent"], outboundTag: "block" },
  },
  {
    key: "block-iran",
    fa: "مسدود کردن سایت‌ها و IPهای ایران",
    en: "Block Iranian sites and IPs",
    needs: ["geoip.dat", "geosite.dat"],
    rule: {
      domain: ["geosite:category-ir"],
      ip: ["geoip:ir"],
      outboundTag: "block",
    },
  },
  {
    key: "block-ads",
    fa: "مسدود کردن تبلیغات",
    en: "Block ads",
    needs: ["geosite.dat"],
    rule: { domain: ["geosite:category-ads-all"], outboundTag: "block" },
  },
  {
    key: "direct-iran",
    fa: "سایت‌های ایران مستقیم",
    en: "Iranian sites direct",
    needs: ["geoip.dat", "geosite.dat"],
    rule: {
      domain: ["geosite:category-ir"],
      ip: ["geoip:ir"],
      outboundTag: "direct",
    },
  },
  {
    key: "ai-sites",
    fa: "سایت‌های هوش مصنوعی از خروجی دیگر",
    en: "AI sites through another outbound",
    needs: ["geosite.dat"],
    rule: {
      domain: ["geosite:openai", "geosite:anthropic", "geosite:google-gemini"],
    },
  },
];

export const COUNTRY_NAMES: Record<string, [string, string]> = {
  AT: ["اتریش", "Austria"],
  AU: ["استرالیا", "Australia"],
  BE: ["بلژیک", "Belgium"],
  BG: ["بلغارستان", "Bulgaria"],
  CA: ["کانادا", "Canada"],
  CH: ["سوئیس", "Switzerland"],
  CZ: ["چک", "Czechia"],
  DE: ["آلمان", "Germany"],
  DK: ["دانمارک", "Denmark"],
  EE: ["استونی", "Estonia"],
  ES: ["اسپانیا", "Spain"],
  FI: ["فنلاند", "Finland"],
  FR: ["فرانسه", "France"],
  GB: ["انگلیس", "United Kingdom"],
  HR: ["کرواسی", "Croatia"],
  HU: ["مجارستان", "Hungary"],
  IE: ["ایرلند", "Ireland"],
  IN: ["هند", "India"],
  IT: ["ایتالیا", "Italy"],
  JP: ["ژاپن", "Japan"],
  LV: ["لتونی", "Latvia"],
  NL: ["هلند", "Netherlands"],
  NO: ["نروژ", "Norway"],
  PL: ["لهستان", "Poland"],
  PT: ["پرتغال", "Portugal"],
  RO: ["رومانی", "Romania"],
  RS: ["صربستان", "Serbia"],
  SE: ["سوئد", "Sweden"],
  SG: ["سنگاپور", "Singapore"],
  SK: ["اسلواکی", "Slovakia"],
  US: ["آمریکا", "United States"],
};

export function flag(cc?: string) {
  if (!cc || cc.length !== 2) return "🌐";
  return String.fromCodePoint(
    ...[...cc.toUpperCase()].map((c) => 0x1f1a5 + c.charCodeAt(0)),
  );
}

export function move<T>(list: T[], from: number, to: number): T[] {
  if (to < 0 || to >= list.length) return list;
  const out = [...list];
  const [x] = out.splice(from, 1);
  out.splice(to, 0, x);
  return out;
}

function slug(s: string) {
  return (
    String(s)
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, "-")
      .replace(/^-|-$/g, "")
      .slice(0, 24) || "proxy"
  );
}

// --- outbound tests ---------------------------------------------------------------

export interface ProbeResult {
  ok: boolean;
  connectMs?: number;
  pingMs?: number;
  exitIp?: string;
  country?: string;
  colo?: string;
  error?: string;
}
interface ProbeAnswer {
  result: ProbeResult;
  via: { kind: "node" | "panel"; nodeId?: number; name?: string };
}

export function pingColor(ms?: number) {
  if (!ms) return "gray";
  return ms < 250 ? "teal" : ms < 600 ? "yellow" : "orange";
}

/** One line showing a test result: ping, exit address and country. */
export function ProbeLine({
  answer,
  busy,
}: {
  answer?: ProbeAnswer | null;
  busy?: boolean;
}) {
  const i = useI18n();
  const { t } = i;
  if (busy)
    return (
      <Group gap={6}>
        <Loader size={12} />
        <Text size="xs" c="dimmed">
          {t("در حال تست…", "Testing…")}
        </Text>
      </Group>
    );
  if (!answer) return null;
  const r = answer.result;
  const where =
    answer.via.kind === "node"
      ? t(`از نود ${answer.via.name}`, `from node ${answer.via.name}`)
      : t("از سرور پنل", "from the panel server");
  if (!r.ok)
    return (
      <Tooltip label={where} withArrow>
        <Text size="xs" c="red.4" lineClamp={2}>
          ✕ {r.error || t("وصل نشد", "No connection")}
        </Text>
      </Tooltip>
    );
  return (
    <Tooltip
      label={`${where} · ${t("اولین درخواست", "first request")} ${r.connectMs}ms${r.colo ? " · " + r.colo : ""}`}
      withArrow
    >
      <Group gap={6} wrap="nowrap">
        <Badge
          size="sm"
          variant="light"
          color={pingColor(r.pingMs)}
          leftSection={<IconActivityHeartbeat size={12} />}
        >
          {i.num(r.pingMs ?? 0)} ms
        </Badge>
        {r.country && <Text size="sm">{flag(r.country)}</Text>}
        {r.exitIp && (
          <Text size="xs" c="dimmed" className="ltr" truncate>
            {r.exitIp}
          </Text>
        )}
      </Group>
    </Tooltip>
  );
}

export function useProbe() {
  return useAction((body: Json) => post<ProbeAnswer>("/outbounds/test", body));
}

// --- outbounds --------------------------------------------------------------------

type Kind = "warp" | "psiphon" | "direct" | "block" | "proxy" | "other";

export function kindOf(o: Json): Kind {
  const k = o?._asp?.kind;
  if (k === "warp" || k === "psiphon") return k;
  if (o.protocol === "freedom") return "direct";
  if (o.protocol === "blackhole") return "block";
  if (
    [
      "vless",
      "vmess",
      "trojan",
      "shadowsocks",
      "socks",
      "http",
      "hysteria",
      "wireguard",
    ].includes(o.protocol)
  )
    return "proxy";
  return "other";
}

const KIND_COLOR: Record<Kind, string> = {
  warp: "orange",
  psiphon: "grape",
  direct: "teal",
  block: "red",
  proxy: "blue",
  other: "gray",
};

function KindBadge({ o }: { o: Json }) {
  const k = kindOf(o);
  const label =
    k === "warp"
      ? o._asp?.warpPlus
        ? "WARP+"
        : "WARP"
      : k === "psiphon"
        ? "Psiphon"
        : o.protocol;
  return (
    <Badge
      size="sm"
      variant="light"
      color={KIND_COLOR[k]}
      className="ltr"
      style={{ textTransform: "none" }}
    >
      {label}
    </Badge>
  );
}

function describe(
  o: Json,
  t: (fa: string, en: string) => string,
  lang: string,
): ReactNode {
  const k = kindOf(o);
  if (k === "psiphon") {
    const cc = o._asp?.country as string;
    const n = cc ? COUNTRY_NAMES[cc] : undefined;
    return (
      <>
        {flag(cc)}{" "}
        {cc
          ? n
            ? lang === "fa"
              ? n[0]
              : n[1]
            : cc
          : t("هر کشوری", "Any country")}
        {cc && (
          <Text span size="xs" c="dimmed" ff="monospace" ms={4}>
            {cc}
          </Text>
        )}
      </>
    );
  }
  if (k === "warp")
    return getPath(o, "settings.peers.0.endpoint") ?? "Cloudflare";
  if (k === "direct")
    return t("خروج مستقیم از خود سرور", "Straight out of the server");
  if (k === "block") return t("ترافیک دور ریخته می‌شود", "Traffic is dropped");
  const server =
    getPath(o, "settings.vnext.0.address") ??
    getPath(o, "settings.servers.0.address") ??
    getPath(o, "settings.address") ??
    getPath(o, "settings.peers.0.endpoint");
  const port =
    getPath(o, "settings.vnext.0.port") ??
    getPath(o, "settings.servers.0.port") ??
    getPath(o, "settings.port");
  return server ? `${server}${port ? ":" + port : ""}` : "";
}

export function OutboundsPanel({
  cfg,
  setCfg,
  nodes,
  profileNodes,
}: {
  cfg: Json;
  setCfg: (c: Json) => void;
  nodes: Node[];
  profileNodes: Node[];
}) {
  const i = useI18n();
  const { t } = i;
  const outbounds: Json[] = cfg.outbounds ?? [];
  const [paste, setPaste] = useState(false);
  const [warp, setWarp] = useState(false);
  const [psiphon, setPsiphon] = useState(false);
  const [json, setJson] = useState<{ index: number; text: string } | null>(
    null,
  );
  const [tests, setTests] = useState<Record<string, ProbeAnswer | null>>({});
  const [testing, setTesting] = useState<Record<string, boolean>>({});
  const set = (list: Json[]) => setCfg({ ...cfg, outbounds: list });
  const tags = outbounds.map((o) => o.tag);
  const unique = (base: string) => {
    let tag = base;
    for (let n = 2; tags.includes(tag); n++) tag = `${base}-${n}`;
    return tag;
  };
  const add = (list: Json[]) => set([...outbounds, ...list]);
  const rules: Json[] = cfg.routing?.rules ?? [];
  const balancers: Json[] = cfg.routing?.balancers ?? [];
  const usedBy = (tag: string) => {
    const r = rules.filter(
      (x) => x.outboundTag === tag && !x._asp?.default,
    ).length;
    const def = rules.some((x) => x._asp?.default && x.outboundTag === tag);
    const bal = balancers.some((b) => (b.selector ?? []).includes(tag));
    return {
      r,
      def:
        def ||
        (!rules.some((x) => x._asp?.default) && outbounds[0]?.tag === tag),
      bal,
    };
  };
  const test = async (o: Json) => {
    setTesting((s) => ({ ...s, [o.tag]: true }));
    try {
      const a = await post<ProbeAnswer>("/outbounds/test", { outbound: o });
      setTests((s) => ({ ...s, [o.tag]: a }));
    } catch (e) {
      setTests((s) => ({
        ...s,
        [o.tag]: {
          result: { ok: false, error: errorText(e, i) },
          via: { kind: "panel" },
        },
      }));
    } finally {
      setTesting((s) => ({ ...s, [o.tag]: false }));
    }
  };
  const tunnelState = (o: Json) => {
    if (kindOf(o) !== "psiphon") return null;
    const cc = (o._asp?.country as string) ?? "";
    const states = profileNodes.map(
      (n) => (n.psiphon ?? []).find((p) => p.country === cc)?.state ?? "none",
    );
    if (!profileNodes.length) return null;
    const up = states.filter((s) => s === "connected").length;
    return {
      up,
      total: profileNodes.length,
      waiting: states.some((s) => s === "downloading" || s === "connecting"),
    };
  };

  return (
    <Stack gap="md">
      <Group gap="xs">
        <Menu position="bottom-start" width={260}>
          <Menu.Target>
            <Button variant="gradient" leftSection={<IconPlus size={16} />}>
              {t("افزودن اوت‌باند", "Add outbound")}
            </Button>
          </Menu.Target>
          <Menu.Dropdown>
            <Menu.Item
              leftSection={<IconLink size={15} />}
              onClick={() => setPaste(true)}
            >
              {t("از لینک یا کانفیگ", "From a link or config")}
            </Menu.Item>
            <Menu.Divider />
            <Menu.Item
              onClick={() =>
                add([{ protocol: "freedom", tag: unique("direct") }])
              }
            >
              {t("مستقیم (freedom)", "Direct (freedom)")}
            </Menu.Item>
            <Menu.Item
              onClick={() =>
                add([
                  {
                    protocol: "freedom",
                    tag: unique("direct-ipv4"),
                    settings: { domainStrategy: "UseIPv4" },
                  },
                ])
              }
            >
              {t("مستقیم فقط IPv4", "Direct, IPv4 only")}
            </Menu.Item>
            <Menu.Item
              onClick={() =>
                add([{ protocol: "blackhole", tag: unique("block") }])
              }
            >
              {t("مسدود (blackhole)", "Block (blackhole)")}
            </Menu.Item>
            <Menu.Item
              onClick={() => add([{ protocol: "dns", tag: unique("dns-out") }])}
            >
              DNS
            </Menu.Item>
            <Menu.Item
              onClick={() =>
                setJson({
                  index: -1,
                  text: '{\n  "protocol": "socks",\n  "tag": "my-proxy",\n  "settings": {"servers": [{"address": "127.0.0.1", "port": 1080}]}\n}',
                })
              }
            >
              {t("JSON دلخواه", "Custom JSON")}
            </Menu.Item>
          </Menu.Dropdown>
        </Menu>
        <Button
          variant="default"
          leftSection={<IconCloud size={16} />}
          onClick={() => setWarp(true)}
        >
          {t("افزودن WARP", "Add WARP")}
        </Button>
        <Button
          variant="default"
          leftSection={<IconShieldHalf size={16} />}
          onClick={() => setPsiphon(true)}
        >
          {t("افزودن Psiphon", "Add Psiphon")}
        </Button>
        {outbounds.length > 1 && (
          <Button
            variant="subtle"
            leftSection={<IconActivityHeartbeat size={16} />}
            onClick={() =>
              outbounds
                .filter(
                  (o) =>
                    !["direct", "block"].includes(kindOf(o)) && !o._aspDisabled,
                )
                .forEach((o) => test(o))
            }
          >
            {t("تست همه", "Test all")}
          </Button>
        )}
      </Group>

      <SimpleGrid cols={{ base: 1, sm: 2, xl: 3 }} spacing="md">
        {outbounds.map((o, k) => {
          const off = !!o._aspDisabled;
          const u = usedBy(o.tag);
          const tun = tunnelState(o);
          const testable =
            !["direct", "block"].includes(kindOf(o)) && o.protocol !== "dns";
          return (
            <Card
              key={k}
              className={`ob-card ob-${kindOf(o)}`}
              style={{ opacity: off ? 0.55 : 1 }}
            >
              <Group justify="space-between" wrap="nowrap" align="flex-start">
                <Box style={{ minWidth: 0 }}>
                  <Text fw={800} className="ltr" truncate>
                    {o.tag || t("بدون نام", "untitled")}
                  </Text>
                  <Group gap={6} mt={6}>
                    <KindBadge o={o} />
                    {u.def && (
                      <Badge
                        size="sm"
                        color="brand"
                        variant="filled"
                        leftSection={<IconStar size={11} />}
                      >
                        {t("پیش‌فرض", "default")}
                      </Badge>
                    )}
                    {off && (
                      <Badge size="sm" color="gray">
                        {t("خاموش", "off")}
                      </Badge>
                    )}
                  </Group>
                </Box>
                <Group gap={2} wrap="nowrap">
                  {testable && (
                    <Button
                      size="compact-sm"
                      variant="subtle"
                      leftSection={<IconActivityHeartbeat size={14} />}
                      loading={testing[o.tag]}
                      disabled={off}
                      onClick={() => test(o)}
                    >
                      {t("تست", "Test")}
                    </Button>
                  )}
                  <Menu position="bottom-end" withinPortal>
                    <Menu.Target>
                      <ActionIcon variant="subtle" aria-label="menu">
                        <IconDots size={16} />
                      </ActionIcon>
                    </Menu.Target>
                    <Menu.Dropdown>
                      <Menu.Item
                        leftSection={<IconEdit size={15} />}
                        onClick={() =>
                          setJson({
                            index: k,
                            text: JSON.stringify(o, null, 2),
                          })
                        }
                      >
                        {t("ویرایش JSON", "Edit JSON")}
                      </Menu.Item>
                      <Menu.Item
                        leftSection={<IconArrowUp size={15} />}
                        disabled={k === 0}
                        onClick={() => set(move(outbounds, k, k - 1))}
                      >
                        {t("بالاتر", "Move up")}
                      </Menu.Item>
                      <Menu.Item
                        onClick={() =>
                          set(
                            outbounds.map((x, n) =>
                              n === k
                                ? setPath(
                                    x,
                                    "_aspDisabled",
                                    off ? undefined : true,
                                  )
                                : x,
                            ),
                          )
                        }
                      >
                        {off
                          ? t("روشن کردن", "Turn on")
                          : t("خاموش کردن", "Turn off")}
                      </Menu.Item>
                      <Menu.Divider />
                      <Menu.Item
                        color="red"
                        leftSection={<IconTrash size={15} />}
                        onClick={() => set(outbounds.filter((_, n) => n !== k))}
                      >
                        {t("حذف", "Delete")}
                      </Menu.Item>
                    </Menu.Dropdown>
                  </Menu>
                </Group>
              </Group>
              <Text size="sm" fw={600} mt="sm" className="ltr-auto" truncate>
                {describe(o, t, i.lang)}
              </Text>
              {tun && (
                <Group gap={6} mt={6}>
                  <span
                    className="status-dot"
                    style={{
                      background:
                        tun.up === tun.total
                          ? "var(--mantine-color-teal-5)"
                          : tun.waiting
                            ? "var(--mantine-color-yellow-5)"
                            : "var(--mantine-color-red-5)",
                    }}
                  />
                  <Text size="xs" c="dimmed">
                    {t(
                      `تونل روی ${i.num(tun.up)} از ${i.num(tun.total)} نود وصل`,
                      `Tunnel up on ${tun.up} of ${tun.total} nodes`,
                    )}
                    {tun.waiting ? t(" · در حال اتصال", " · connecting") : ""}
                  </Text>
                </Group>
              )}
              <Box mt="sm" mih={22}>
                <ProbeLine answer={tests[o.tag]} busy={testing[o.tag]} />
              </Box>
              <Text
                size="xs"
                c="dimmed"
                mt="sm"
                pt="xs"
                style={{ borderTop: "1px solid var(--asp-border)" }}
              >
                {u.r || u.def || u.bal
                  ? [
                      u.def && t("خروجی پیش‌فرض", "default route"),
                      u.r && t(`${i.num(u.r)} قانون`, `${u.r} rules`),
                      u.bal && t("در گروه خودکار", "in the auto group"),
                    ]
                      .filter(Boolean)
                      .join(" · ")
                  : t(
                      "هنوز در مسیریابی استفاده نشده",
                      "Not used by routing yet",
                    )}
              </Text>
            </Card>
          );
        })}
      </SimpleGrid>

      {paste && (
        <PasteOutbound
          unique={unique}
          onClose={() => setPaste(false)}
          onAdd={(o) => {
            add([o]);
            setPaste(false);
          }}
        />
      )}
      {warp && (
        <WarpModal
          unique={unique}
          nodes={nodes}
          onClose={() => setWarp(false)}
          onAdd={(o) => {
            add([o]);
            setWarp(false);
          }}
        />
      )}
      {psiphon && (
        <PsiphonModal
          existing={outbounds
            .filter((o) => kindOf(o) === "psiphon")
            .map((o) => (o._asp?.country as string) ?? "")}
          onClose={() => setPsiphon(false)}
          onAdd={(list) => {
            add(list.map((o) => ({ ...o, tag: unique(o.tag) })));
            setPsiphon(false);
          }}
        />
      )}
      <Modal
        opened={!!json}
        onClose={() => setJson(null)}
        title={t("اوت‌باند (JSON)", "Outbound (JSON)")}
        size="lg"
      >
        {json && (
          <JsonEdit
            text={json.text}
            onSave={(o) => {
              if (json.index < 0) add([o]);
              else set(outbounds.map((x, n) => (n === json.index ? o : x)));
              setJson(null);
            }}
          />
        )}
      </Modal>
    </Stack>
  );
}

function JsonEdit({
  text,
  onSave,
}: {
  text: string;
  onSave: (o: Json) => void;
}) {
  const { t } = useI18n();
  const [v, setV] = useState(text);
  const [err, setErr] = useState("");
  return (
    <Stack>
      <Textarea
        className="code-area"
        autosize
        minRows={10}
        maxRows={24}
        value={v}
        onChange={(e) => setV(e.currentTarget.value)}
        error={err || undefined}
        spellCheck={false}
      />
      <Group justify="flex-end">
        <Button
          variant="gradient"
          onClick={() => {
            try {
              const o = JSON.parse(v);
              if (typeof o !== "object" || Array.isArray(o))
                throw new Error(
                  t("باید یک شیء JSON باشد", "Must be one JSON object"),
                );
              onSave(o);
            } catch (e) {
              setErr((e as Error).message);
            }
          }}
        >
          {t("تأیید", "Done")}
        </Button>
      </Group>
    </Stack>
  );
}

interface Analysis {
  kind: string;
  error?: string;
  spec?: Json;
  xray?: Json;
  link?: string;
  issues?: { severity: string; message: string }[];
}

function PasteOutbound({
  unique,
  onAdd,
  onClose,
}: {
  unique: (b: string) => string;
  onAdd: (o: Json) => void;
  onClose: () => void;
}) {
  const i = useI18n();
  const { t } = i;
  const [input, setInput] = useState("");
  const [items, setItems] = useState<Analysis[] | null>(null);
  const [pick, setPick] = useState(0);
  const [tag, setTag] = useState("");
  const probe = useProbe();
  const parse = useAction(
    (text: string) =>
      post<{ items: Analysis[] }>("/tools/parse-outbound", { input: text }),
    {
      onDone: (r) => {
        setItems(r.items);
        setPick(0);
        probe.reset();
        const first = r.items.find((x) => x.xray);
        setTag(
          unique(slug(first?.spec?.remark || first?.spec?.protocol || "proxy")),
        );
      },
    },
  );
  const usable = (items ?? []).filter((x) => x.xray);
  const chosen = usable[pick];
  return (
    <Modal
      opened
      onClose={onClose}
      title={t("افزودن اوت‌باند از لینک", "Add an outbound from a link")}
      size="lg"
    >
      <Stack>
        <Textarea
          className="code-area"
          autosize
          minRows={3}
          maxRows={8}
          placeholder={
            'vless://…  vmess://…  trojan://…  ss://…  hysteria2://…  socks5://…  wireguard://…\n{"protocol": "…"}'
          }
          value={input}
          onChange={(e) => setInput(e.currentTarget.value)}
        />
        <Button
          variant="light"
          leftSection={<IconWand size={16} />}
          disabled={!input.trim()}
          loading={parse.isPending}
          onClick={() => parse.mutate(input)}
        >
          {t("تشخیص", "Detect")}
        </Button>
        {items && usable.length === 0 && (
          <Alert color="red" variant="light">
            {items[0]?.error ??
              t(
                "چیز قابل‌استفاده‌ای پیدا نشد. اوت‌باندهای غیر Xray (مثل TUIC) فعلاً در پروفایل پشتیبانی نمی‌شوند.",
                "Nothing usable. Non-Xray outbounds (such as TUIC) are not supported in profiles yet.",
              )}
          </Alert>
        )}
        {chosen && (
          <>
            {usable.length > 1 && (
              <Select
                label={t("کدام؟", "Which one?")}
                data={usable.map((x, k) => ({
                  value: String(k),
                  label: `${x.spec?.protocol} · ${x.spec?.remark || x.spec?.server}`,
                }))}
                value={String(pick)}
                onChange={(v) => {
                  setPick(Number(v ?? 0));
                  probe.reset();
                }}
                allowDeselect={false}
              />
            )}
            <Card p="sm" style={{ background: "var(--asp-muted-bg)" }}>
              <Group justify="space-between" wrap="nowrap">
                <Group gap="xs" mb={6}>
                  <Badge>{chosen.spec?.protocol}</Badge>
                  <Text size="sm" fw={700} className="ltr">
                    {chosen.spec?.server}:{chosen.spec?.port}
                  </Text>
                  {chosen.spec?.transport?.type && (
                    <Badge variant="outline">
                      {chosen.spec.transport.type}
                    </Badge>
                  )}
                  {chosen.spec?.tls && (
                    <Badge variant="outline">
                      {chosen.spec.tls.reality ? "REALITY" : "TLS"}
                    </Badge>
                  )}
                </Group>
                <Button
                  size="compact-sm"
                  variant="subtle"
                  leftSection={<IconActivityHeartbeat size={14} />}
                  loading={probe.isPending}
                  onClick={() => probe.mutate({ outbound: chosen.xray })}
                >
                  {t("تست", "Test")}
                </Button>
              </Group>
              {(chosen.issues ?? []).map((x, k) => (
                <Text
                  key={k}
                  size="xs"
                  c={x.severity === "error" ? "red.4" : "orange.4"}
                >
                  • {x.message}
                </Text>
              ))}
              <Box mt={6}>
                <ProbeLine answer={probe.data} />
                {probe.error != null && (
                  <Text size="xs" c="red.4">
                    {errorText(probe.error, i)}
                  </Text>
                )}
              </Box>
            </Card>
            <TextInput
              label={t("نام (tag)", "Tag")}
              description={t(
                "در مسیریابی با این نام انتخابش می‌کنی",
                "Routing picks it by this name",
              )}
              value={tag}
              onChange={(e) =>
                setTag(e.currentTarget.value.replace(/\s/g, "-"))
              }
              classNames={{ input: "ltr" }}
            />
            <Group justify="flex-end">
              <Button
                variant="gradient"
                disabled={!tag}
                onClick={() =>
                  onAdd({ ...chosen.xray, tag, _asp: { source: chosen.link } })
                }
              >
                {t("افزودن", "Add")}
              </Button>
            </Group>
          </>
        )}
      </Stack>
    </Modal>
  );
}

function WarpModal({
  unique,
  nodes,
  onAdd,
  onClose,
}: {
  unique: (b: string) => string;
  nodes: Node[];
  onAdd: (o: Json) => void;
  onClose: () => void;
}) {
  const i = useI18n();
  const { t } = i;
  const [tag, setTag] = useState(unique("warp"));
  const [license, setLicense] = useState("");
  const [endpoint, setEndpoint] = useState("");
  const [from, setFrom] = useState<string>("auto");
  const [made, setMade] = useState<{
    outbound: Json;
    plus: boolean;
    via: ProbeAnswer["via"];
    warning?: string;
  } | null>(null);
  const probe = useProbe();
  const reg = useAction(
    () =>
      post<{
        outbound: Json;
        plus: boolean;
        via: ProbeAnswer["via"];
        warning?: string;
      }>("/outbounds/warp", {
        tag,
        license: license.trim(),
        endpoint: endpoint.trim(),
        nodeId: from === "auto" ? undefined : Number(from),
      }),
    {
      onDone: (r) => {
        setMade(r);
        probe.reset();
      },
    },
  );
  const connected = nodes.filter((n) => n.connected && n.enabled);
  return (
    <Modal
      opened
      onClose={onClose}
      title={t("افزودن Cloudflare WARP", "Add Cloudflare WARP")}
      size="lg"
    >
      <Stack>
        <Text size="sm" c="dimmed">
          {t(
            "یک دستگاه WARP رایگان در Cloudflare ثبت می‌شود و به‌صورت اوت‌باند WireGuard اضافه می‌شود؛ ترافیکی که به آن بفرستی با IP کلادفلر خارج می‌شود (برای باز شدن سایت‌هایی که IP دیتاسنتر را نمی‌پذیرند).",
            "A free WARP device is registered with Cloudflare and added as a WireGuard outbound; traffic you send to it leaves with a Cloudflare address (for sites that refuse datacenter IPs).",
          )}
        </Text>
        <SimpleGrid cols={{ base: 1, sm: 2 }}>
          <TextInput
            label={t("نام (tag)", "Tag")}
            value={tag}
            onChange={(e) => setTag(e.currentTarget.value.replace(/\s/g, "-"))}
            classNames={{ input: "ltr" }}
          />
          <TextInput
            label={t(
              "کلید لایسنس WARP+ (اختیاری)",
              "WARP+ license key (optional)",
            )}
            value={license}
            onChange={(e) => setLicense(e.currentTarget.value)}
            classNames={{ input: "ltr" }}
            placeholder="xxxxxxxx-xxxxxxxx-xxxxxxxx"
          />
          <TextInput
            label={t("اندپوینت (اختیاری)", "Endpoint (optional)")}
            description={t(
              "IP:پورت اسکن‌شده‌ی کلادفلر؛ خالی = پیش‌فرض",
              "A scanned Cloudflare IP:port; empty = default",
            )}
            value={endpoint}
            onChange={(e) => setEndpoint(e.currentTarget.value)}
            classNames={{ input: "ltr" }}
            placeholder="engage.cloudflareclient.com:2408"
          />
          <Select
            label={t("ثبت از", "Register from")}
            description={t(
              "اگر سرور پنل به Cloudflare دسترسی ندارد، از یک نود",
              "From a node when the panel cannot reach Cloudflare",
            )}
            data={[
              {
                value: "auto",
                label: t(
                  "خودکار (پنل، بعد نود)",
                  "Automatic (panel, then a node)",
                ),
              },
              ...connected.map((n) => ({ value: String(n.id), label: n.name })),
            ]}
            value={from}
            onChange={(v) => setFrom(v ?? "auto")}
            allowDeselect={false}
          />
        </SimpleGrid>
        {reg.error != null && (
          <Alert color="red" variant="light">
            {errorText(reg.error, i)}
          </Alert>
        )}
        {made ? (
          <Card p="sm" style={{ background: "var(--asp-muted-bg)" }}>
            <Group justify="space-between">
              <Group gap="xs">
                <Badge color="orange">{made.plus ? "WARP+" : "WARP"}</Badge>
                <Text size="sm" fw={700}>
                  {t("ثبت شد", "Registered")}
                </Text>
                <Text size="xs" c="dimmed">
                  {made.via.kind === "node"
                    ? t(`از نود ${made.via.name}`, `from node ${made.via.name}`)
                    : t("از پنل", "from the panel")}
                </Text>
              </Group>
              <Button
                size="compact-sm"
                variant="subtle"
                leftSection={<IconActivityHeartbeat size={14} />}
                loading={probe.isPending}
                onClick={() => probe.mutate({ outbound: made.outbound })}
              >
                {t("تست", "Test")}
              </Button>
            </Group>
            {made.warning && (
              <Text size="xs" c="orange.4" mt={4}>
                {made.warning}
              </Text>
            )}
            <Box mt={6}>
              <ProbeLine answer={probe.data} />
            </Box>
          </Card>
        ) : null}
        <Group justify="flex-end">
          {!made ? (
            <Button
              variant="gradient"
              leftSection={<IconCloud size={16} />}
              loading={reg.isPending}
              disabled={!tag}
              onClick={() => reg.mutate(undefined)}
            >
              {t("ثبت در Cloudflare", "Register with Cloudflare")}
            </Button>
          ) : (
            <Button
              variant="gradient"
              leftSection={<IconPlus size={16} />}
              onClick={() => onAdd(made.outbound)}
            >
              {t("افزودن به اوت‌باندها", "Add to outbounds")}
            </Button>
          )}
        </Group>
      </Stack>
    </Modal>
  );
}

function PsiphonModal({
  existing,
  onAdd,
  onClose,
}: {
  existing: string[];
  onAdd: (list: Json[]) => void;
  onClose: () => void;
}) {
  const i = useI18n();
  const { t } = i;
  const countries = useQuery({
    queryKey: ["psiphon-countries"],
    queryFn: () => get<{ countries: string[] }>("/outbounds/psiphon"),
  });
  const [picked, setPicked] = useState<string[]>([]);
  const [tests, setTests] = useState<Record<string, ProbeAnswer | null>>({});
  const [busy, setBusy] = useState<Record<string, boolean>>({});
  const [filter, setFilter] = useState("");
  const add = useAction(
    (list: string[]) =>
      post<{ outbounds: Json[] }>("/outbounds/psiphon", { countries: list }),
    { onDone: (r) => onAdd(r.outbounds) },
  );
  const test = async (cc: string) => {
    setBusy((s) => ({ ...s, [cc]: true }));
    try {
      const a = await post<ProbeAnswer>(
        "/outbounds/test",
        cc === "ANY" ? { psiphonAny: true } : { psiphon: cc },
      );
      setTests((s) => ({ ...s, [cc]: a }));
    } catch (e) {
      setTests((s) => ({
        ...s,
        [cc]: {
          result: { ok: false, error: errorText(e, i) },
          via: { kind: "panel" },
        },
      }));
    } finally {
      setBusy((s) => ({ ...s, [cc]: false }));
    }
  };
  const list = ["ANY", ...(countries.data?.countries ?? [])].filter((cc) => {
    if (!filter) return true;
    const n = COUNTRY_NAMES[cc];
    return `${cc} ${n?.[0] ?? ""} ${n?.[1] ?? ""}`
      .toLowerCase()
      .includes(filter.toLowerCase());
  });
  const has = (cc: string) => existing.includes(cc === "ANY" ? "" : cc);
  return (
    <Modal
      opened
      onClose={onClose}
      title={t("افزودن Psiphon", "Add Psiphon")}
      size="lg"
      scrollAreaComponent={ScrollArea.Autosize}
    >
      <Stack gap="sm">
        <Text size="sm" c="dimmed">
          {t(
            "هر کشور یک تونل Psiphon روی نود است که خروجی آن کشور را می‌دهد. نود برنامه‌ی رسمی Psiphon را یک‌بار دانلود می‌کند (فقط لینوکس x86-64). «تست» روی یک نود وصل، تونل را می‌سازد و پینگ و IP خروجی را نشان می‌دهد؛ ممکن است تا یک دقیقه طول بکشد.",
            "Each country is a Psiphon tunnel on the node that exits in that country. The node downloads Psiphon’s official client once (Linux x86-64 only). “Test” builds the tunnel on a connected node and shows the ping and exit address; it can take up to a minute.",
          )}
        </Text>
        <TextInput
          placeholder={t("جست‌وجوی کشور", "Search countries")}
          value={filter}
          onChange={(e) => setFilter(e.currentTarget.value)}
        />
        {countries.isLoading && <Loader size="sm" />}
        {list.map((cc) => {
          const n = COUNTRY_NAMES[cc];
          const on = picked.includes(cc);
          const already = has(cc);
          return (
            <Card
              key={cc}
              p="sm"
              className={`pick-row${on ? " on" : ""}`}
              withBorder
            >
              <Group justify="space-between" wrap="nowrap">
                <Checkbox
                  disabled={already}
                  checked={on || already}
                  onChange={(e) =>
                    setPicked((p) =>
                      e.currentTarget.checked
                        ? [...p, cc]
                        : p.filter((x) => x !== cc),
                    )
                  }
                  label={
                    <Group gap={8} wrap="nowrap">
                      <Text size="lg">{cc === "ANY" ? "🌐" : flag(cc)}</Text>
                      <Text fw={700} size="sm">
                        {cc === "ANY"
                          ? t("هر کشوری (سریع‌ترین)", "Any country (fastest)")
                          : n
                            ? i.lang === "fa"
                              ? n[0]
                              : n[1]
                            : cc}
                      </Text>
                      {cc !== "ANY" && (
                        <Text size="xs" c="dimmed" ff="monospace">
                          {cc}
                        </Text>
                      )}
                      {already && (
                        <Badge size="xs" variant="light">
                          {t("اضافه شده", "added")}
                        </Badge>
                      )}
                    </Group>
                  }
                />
                <Group gap="xs" wrap="nowrap">
                  <Box visibleFrom="xs">
                    <ProbeLine answer={tests[cc]} busy={busy[cc]} />
                  </Box>
                  <Button
                    size="compact-sm"
                    variant="subtle"
                    leftSection={<IconActivityHeartbeat size={14} />}
                    loading={busy[cc]}
                    onClick={() => test(cc)}
                  >
                    {t("تست", "Test")}
                  </Button>
                </Group>
              </Group>
              <Box hiddenFrom="xs" mt={tests[cc] || busy[cc] ? 6 : 0}>
                <ProbeLine answer={tests[cc]} busy={busy[cc]} />
              </Box>
            </Card>
          );
        })}
        {add.error != null && (
          <Alert color="red" variant="light">
            {errorText(add.error, i)}
          </Alert>
        )}
        <Group justify="flex-end" className="modal-footer">
          <Button variant="default" onClick={onClose}>
            {t("بستن", "Close")}
          </Button>
          <Button
            variant="gradient"
            leftSection={<IconPlus size={16} />}
            disabled={!picked.length}
            loading={add.isPending}
            onClick={() =>
              add.mutate(picked.map((c) => (c === "ANY" ? "" : c)))
            }
          >
            {t(
              `افزودن ${i.num(picked.length)} مورد`,
              `Add selected (${picked.length})`,
            )}
          </Button>
        </Group>
      </Stack>
    </Modal>
  );
}

// --- routing ----------------------------------------------------------------------

const DEFAULT_TAG = "default-route";
const AUTO_TAG = "auto-fastest";

export type DefaultMode = "first" | "outbound" | "auto";

/** The route for traffic no rule matches: a last catch-all rule the panel manages. */
export function defaultRoute(cfg: Json): {
  mode: DefaultMode;
  tag?: string;
  selector: string[];
} {
  const rules: Json[] = cfg.routing?.rules ?? [];
  const r = rules.find((x) => x._asp?.default);
  const bal = (cfg.routing?.balancers ?? []).find(
    (b: Json) => b.tag === AUTO_TAG,
  );
  if (!r)
    return {
      mode: "first",
      tag: cfg.outbounds?.[0]?.tag,
      selector: bal?.selector ?? [],
    };
  if (r.balancerTag === AUTO_TAG)
    return { mode: "auto", selector: bal?.selector ?? [] };
  return {
    mode: "outbound",
    tag: r.outboundTag,
    selector: bal?.selector ?? [],
  };
}

export function setDefaultRoute(
  cfg: Json,
  mode: DefaultMode,
  tag: string | undefined,
  selector: string[],
  probeUrl?: string,
): Json {
  let rules: Json[] = (cfg.routing?.rules ?? []).filter(
    (x: Json) => !x._asp?.default,
  );
  let balancers: Json[] = (cfg.routing?.balancers ?? []).filter(
    (b: Json) => b.tag !== AUTO_TAG,
  );
  let c = cfg;
  if (mode === "outbound" && tag) {
    rules = [
      ...rules,
      {
        type: "field",
        ruleTag: DEFAULT_TAG,
        network: "tcp,udp",
        outboundTag: tag,
        _asp: { default: true },
      },
    ];
  }
  if (mode === "auto" && selector.length) {
    balancers = [
      ...balancers,
      {
        tag: AUTO_TAG,
        selector,
        strategy: { type: "leastPing" },
        fallbackTag: tag || undefined,
      },
    ];
    rules = [
      ...rules,
      {
        type: "field",
        ruleTag: DEFAULT_TAG,
        network: "tcp,udp",
        balancerTag: AUTO_TAG,
        _asp: { default: true },
      },
    ];
    c = setPath(c, "observatory", {
      subjectSelector: selector,
      probeURL: probeUrl || "https://www.gstatic.com/generate_204",
      probeInterval: "1m",
      enableConcurrency: true,
    });
  } else if (
    !balancers.some(
      (b) =>
        b.strategy?.type === "leastPing" || b.strategy?.type === "leastLoad",
    )
  ) {
    c = setPath(c, "observatory", undefined);
  }
  c = setPath(c, "routing.rules", rules.length ? rules : undefined);
  return setPath(
    c,
    "routing.balancers",
    balancers.length ? balancers : undefined,
  );
}

export function RoutingPanel({
  cfg,
  setCfg,
  assets,
}: {
  cfg: Json;
  setCfg: (c: Json) => void;
  assets: Asset[];
}) {
  const i = useI18n();
  const { t } = i;
  const all: Json[] = cfg.routing?.rules ?? [];
  const def = defaultRoute(cfg);
  const rules = all.filter((x) => !x._asp?.default);
  const defRule = all.find((x) => x._asp?.default);
  const [edit, setEdit] = useState<{ index: number; rule: Json } | null>(null);
  const set = (list: Json[]) =>
    setCfg(
      setPath(
        cfg,
        "routing.rules",
        [...list, ...(defRule ? [defRule] : [])].length
          ? [...list, ...(defRule ? [defRule] : [])]
          : undefined,
      ),
    );
  const outs: Json[] = cfg.outbounds ?? [];
  const outTags: string[] = outs.map((o) => o.tag).filter(Boolean);
  const proxyTags = outs
    .filter(
      (o) =>
        !["direct", "block"].includes(kindOf(o)) &&
        o.protocol !== "dns" &&
        o.tag,
    )
    .map((o) => o.tag);
  const inTags: string[] = (cfg.inbounds ?? [])
    .map((o: Json) => o.tag)
    .filter(Boolean);
  const balancerTags: string[] = (cfg.routing?.balancers ?? []).map(
    (b: Json) => b.tag,
  );
  const have = new Set(assets.map((a) => a.name));
  const usesGeo = (r: Json) =>
    JSON.stringify([r.domain, r.ip, r.source]).match(/geo(ip|site):|ext:/);
  const missingGeo =
    all.some((r) => !r._aspDisabled && usesGeo(r)) &&
    !(have.has("geoip.dat") && have.has("geosite.dat"));
  const dir =
    i.dir === "rtl" ? (
      <IconArrowNarrowLeft size={16} />
    ) : (
      <IconArrowNarrowRight size={16} />
    );
  const ensure = (c: Json, tag: string, o: Json) =>
    outTags.includes(tag)
      ? c
      : { ...c, outbounds: [...(c.outbounds ?? []), o] };
  const [selector, setSelector] = useState<string[]>(
    def.selector.length ? def.selector : proxyTags.slice(0, 3),
  );

  return (
    <Stack gap="md">
      <Card className="policy-card">
        <Group justify="space-between" align="flex-start" wrap="wrap" gap="lg">
          <Box maw={420}>
            <Text fw={800}>
              {t(
                "ترافیک بی‌قانون کجا برود؟",
                "Where does unmatched traffic go?",
              )}
            </Text>
            <Text size="sm" c="dimmed" mt={4}>
              {t(
                "ترافیکی که با هیچ قانونی جور نشود از این مسیر می‌رود. «خودکار» بین چند خروجی، سریع‌ترینِ سالم را هر دقیقه انتخاب می‌کند و اگر یکی قطع شود خودش سراغ بعدی می‌رود.",
                "Traffic no rule matches takes this route. “Automatic” keeps picking the fastest healthy outbound among several, every minute, and moves on by itself when one fails.",
              )}
            </Text>
          </Box>
          <Stack gap="xs" style={{ flex: 1, minWidth: 260 }}>
            <SegmentedControl
              fullWidth
              value={
                def.mode === "outbound"
                  ? def.tag === "direct"
                    ? "direct"
                    : def.tag === "block"
                      ? "block"
                      : "outbound"
                  : def.mode
              }
              onChange={(v) => {
                if (v === "first")
                  setCfg(setDefaultRoute(cfg, "first", undefined, []));
                if (v === "direct")
                  setCfg(
                    setDefaultRoute(
                      ensure(cfg, "direct", {
                        protocol: "freedom",
                        tag: "direct",
                      }),
                      "outbound",
                      "direct",
                      [],
                    ),
                  );
                if (v === "block")
                  setCfg(
                    setDefaultRoute(
                      ensure(cfg, "block", {
                        protocol: "blackhole",
                        tag: "block",
                      }),
                      "outbound",
                      "block",
                      [],
                    ),
                  );
                if (v === "outbound")
                  setCfg(
                    setDefaultRoute(
                      cfg,
                      "outbound",
                      proxyTags[0] ?? outTags[0],
                      [],
                    ),
                  );
                if (v === "auto")
                  setCfg(
                    setDefaultRoute(
                      cfg,
                      "auto",
                      "direct",
                      selector.length ? selector : proxyTags.slice(0, 3),
                    ),
                  );
              }}
              data={[
                { value: "first", label: t("اولین", "First") },
                { value: "direct", label: t("مستقیم", "Direct") },
                { value: "outbound", label: t("اوت‌باند", "Outbound") },
                { value: "auto", label: t("خودکار", "Automatic") },
                { value: "block", label: t("مسدود", "Block") },
              ]}
            />
            {def.mode === "first" && (
              <Text size="xs" c="dimmed">
                {t(
                  `طبق رفتار Xray: اولین اوت‌باند (${outTags[0] ?? "—"})`,
                  `As Xray does: the first outbound (${outTags[0] ?? "—"})`,
                )}
              </Text>
            )}
            {def.mode === "outbound" &&
              def.tag !== "direct" &&
              def.tag !== "block" && (
                <Select
                  data={outTags}
                  value={def.tag}
                  allowDeselect={false}
                  onChange={(v) =>
                    v && setCfg(setDefaultRoute(cfg, "outbound", v, []))
                  }
                  label={t("اوت‌باند", "Outbound")}
                />
              )}
            {def.mode === "auto" && (
              <>
                <MultiSelect
                  label={t("بین این خروجی‌ها", "Among these outbounds")}
                  data={proxyTags}
                  value={def.selector}
                  onChange={(v) => {
                    setSelector(v);
                    setCfg(
                      setDefaultRoute(
                        cfg,
                        "auto",
                        getPath(cfg, "routing.balancers")?.find(
                          (b: Json) => b.tag === AUTO_TAG,
                        )?.fallbackTag,
                        v,
                      ),
                    );
                  }}
                  error={
                    def.selector.length < 2
                      ? t(
                          "حداقل دو خروجی انتخاب کن",
                          "Pick at least two outbounds",
                        )
                      : undefined
                  }
                />
                <Select
                  label={t("اگر همه قطع بودند", "If all of them are down")}
                  data={outTags}
                  clearable
                  value={
                    (cfg.routing?.balancers ?? []).find(
                      (b: Json) => b.tag === AUTO_TAG,
                    )?.fallbackTag ?? null
                  }
                  onChange={(v) =>
                    setCfg(
                      setDefaultRoute(
                        cfg,
                        "auto",
                        v ?? undefined,
                        def.selector,
                      ),
                    )
                  }
                />
              </>
            )}
          </Stack>
        </Group>
      </Card>

      <Group justify="space-between" wrap="wrap">
        <Select
          label={t("استراتژی دامنه", "Domain strategy")}
          description={t(
            "IPIfNonMatch: اگر دامنه با قانونی نخورد، IPاش را هم بررسی کن",
            "IPIfNonMatch: when no domain rule matches, try its IP",
          )}
          w={280}
          data={["AsIs", "IPIfNonMatch", "IPOnDemand"]}
          value={cfg.routing?.domainStrategy ?? "AsIs"}
          allowDeselect={false}
          onChange={(v) =>
            setCfg(setPath(cfg, "routing.domainStrategy", v ?? "AsIs"))
          }
        />
        <Group gap="xs">
          <Menu position="bottom-end" width={300}>
            <Menu.Target>
              <Button
                variant="default"
                leftSection={<IconShieldOff size={16} />}
              >
                {t("قانون آماده", "Ready-made rule")}
              </Button>
            </Menu.Target>
            <Menu.Dropdown>
              {PRESETS.map((p) => (
                <Menu.Item
                  key={p.key}
                  disabled={rules.some((r) => r.ruleTag === p.key)}
                  onClick={() => {
                    if (!p.rule.outboundTag) {
                      setEdit({
                        index: -1,
                        rule: {
                          type: "field",
                          ruleTag: p.key,
                          ...p.rule,
                          outboundTag: proxyTags[0],
                        },
                      });
                      return;
                    }
                    let c = cfg;
                    const o: Json[] = c.outbounds ?? [];
                    if (
                      p.rule.outboundTag === "block" &&
                      !o.some((x) => x.tag === "block")
                    )
                      c = {
                        ...c,
                        outbounds: [
                          ...o,
                          { protocol: "blackhole", tag: "block" },
                        ],
                      };
                    if (
                      p.rule.outboundTag === "direct" &&
                      !o.some((x) => x.tag === "direct")
                    )
                      c = {
                        ...c,
                        outbounds: [
                          ...(c.outbounds ?? []),
                          { protocol: "freedom", tag: "direct" },
                        ],
                      };
                    const rest: Json[] = c.routing?.rules ?? [];
                    setCfg(
                      setPath(c, "routing.rules", [
                        { type: "field", ruleTag: p.key, ...p.rule },
                        ...rest,
                      ]),
                    );
                  }}
                >
                  <Text size="sm">{i.lang === "fa" ? p.fa : p.en}</Text>
                  {p.needs && (
                    <Text size="xs" c="dimmed">
                      {t("نیاز به فایل geo", "Needs geo files")}
                    </Text>
                  )}
                </Menu.Item>
              ))}
            </Menu.Dropdown>
          </Menu>
          <Button
            variant="gradient"
            leftSection={<IconPlus size={16} />}
            onClick={() =>
              setEdit({
                index: -1,
                rule: {
                  type: "field",
                  outboundTag: proxyTags[0] ?? outTags[0],
                },
              })
            }
          >
            {t("قانون جدید", "New rule")}
          </Button>
        </Group>
      </Group>
      {missingGeo && (
        <Alert color="orange" variant="light" p="xs">
          <Text size="xs">
            {t(
              "قانونی از geoip یا geosite استفاده می‌کند ولی فایلش در «فایل‌های نود» نیست؛ بدون آن Xray روی نود بالا نمی‌آید.",
              "A rule uses geoip or geosite but the file is not in “Node files”; without it Xray will not start on the node.",
            )}
          </Text>
        </Alert>
      )}
      <Text size="xs" c="dimmed">
        {t(
          "قانون‌ها به ترتیب بررسی می‌شوند؛ اولین قانونی که بخورد، خروجی را تعیین می‌کند.",
          "Rules are checked in order; the first that matches picks the outbound.",
        )}
      </Text>
      {rules.length === 0 && (
        <Text size="sm" c="dimmed" ta="center" py="lg">
          {t("هنوز قانونی نیست", "No rules yet")}
        </Text>
      )}
      {rules.map((r, k) => {
        const off = !!r._aspDisabled;
        const target = r.outboundTag ?? r.balancerTag;
        const missingOut =
          (r.outboundTag && !outTags.includes(r.outboundTag)) ||
          (r.balancerTag && !balancerTags.includes(r.balancerTag));
        const chips: [string, string][] = [];
        if (r.domain?.length)
          chips.push([
            t("دامنه", "domain"),
            r.domain.slice(0, 2).join(", ") +
              (r.domain.length > 2 ? ` +${r.domain.length - 2}` : ""),
          ]);
        if (r.ip?.length)
          chips.push([
            "IP",
            r.ip.slice(0, 2).join(", ") +
              (r.ip.length > 2 ? ` +${r.ip.length - 2}` : ""),
          ]);
        if (r.port) chips.push([t("پورت", "port"), String(r.port)]);
        if (r.sourcePort)
          chips.push([t("پورت مبدأ", "src port"), String(r.sourcePort)]);
        if (r.source?.length)
          chips.push([t("IP مبدأ", "source"), r.source.slice(0, 2).join(", ")]);
        if (r.network) chips.push(["L4", r.network]);
        if (r.protocol?.length)
          chips.push([t("پروتکل", "protocol"), r.protocol.join(", ")]);
        if (r.user?.length)
          chips.push([
            t("کاربر", "user"),
            r.user
              .map((u: string) => r._asp?.users?.[u] ?? u)
              .slice(0, 3)
              .join(", ") + (r.user.length > 3 ? ` +${r.user.length - 3}` : ""),
          ]);
        return (
          <Card
            key={k}
            p="sm"
            className="rule-card"
            style={{ opacity: off ? 0.5 : 1 }}
          >
            <Group justify="space-between" wrap="nowrap" align="flex-start">
              <Box
                style={{ minWidth: 0, flex: 1 }}
                className="row-click"
                onClick={() => setEdit({ index: k, rule: r })}
              >
                <Group gap="xs" wrap="nowrap">
                  <span className="rule-num">{i.num(k + 1)}</span>
                  {r.ruleTag && (
                    <Text size="sm" fw={700} className="ltr" truncate>
                      {r.ruleTag}
                    </Text>
                  )}
                </Group>
                <Group gap={6} mt={6} wrap="nowrap">
                  <Badge
                    variant="light"
                    color="blue"
                    className="ltr"
                    style={{ textTransform: "none" }}
                  >
                    {r.inboundTag?.length
                      ? r.inboundTag.join(", ")
                      : t("همه", "any")}
                  </Badge>
                  {dir}
                  <Badge
                    variant="light"
                    color={
                      missingOut
                        ? "red"
                        : target === "block"
                          ? "red"
                          : r.balancerTag
                            ? "grape"
                            : "teal"
                    }
                    className="ltr"
                    style={{ textTransform: "none" }}
                    leftSection={
                      r.balancerTag ? <IconBolt size={11} /> : undefined
                    }
                  >
                    {target ?? "—"}
                  </Badge>
                </Group>
                {chips.length > 0 && (
                  <Group gap={6} mt={8}>
                    {chips.map(([k2, v]) => (
                      <span
                        key={k2}
                        className="chip"
                        style={{ padding: "2px 8px", fontSize: 11 }}
                      >
                        <Text span size="xs" c="dimmed" fw={700}>
                          {k2}
                        </Text>
                        <span className="ltr">{v}</span>
                      </span>
                    ))}
                  </Group>
                )}
              </Box>
              <Group gap={2} wrap="nowrap">
                <Switch
                  size="sm"
                  checked={!off}
                  onChange={(e) =>
                    set(
                      rules.map((x, n) =>
                        n === k
                          ? setPath(
                              x,
                              "_aspDisabled",
                              e.currentTarget.checked ? undefined : true,
                            )
                          : x,
                      ),
                    )
                  }
                />
                <ActionIcon
                  disabled={k === 0}
                  onClick={() => set(move(rules, k, k - 1))}
                  aria-label="up"
                >
                  <IconArrowUp size={15} />
                </ActionIcon>
                <ActionIcon
                  disabled={k === rules.length - 1}
                  onClick={() => set(move(rules, k, k + 1))}
                  aria-label="down"
                >
                  <IconArrowDown size={15} />
                </ActionIcon>
                <ActionIcon
                  color="red"
                  onClick={() => set(rules.filter((_, n) => n !== k))}
                  aria-label="delete"
                >
                  <IconTrash size={15} />
                </ActionIcon>
              </Group>
            </Group>
          </Card>
        );
      })}
      {defRule && (
        <Card p="sm" className="rule-card rule-default">
          <Group gap="xs">
            <IconStar size={15} />
            <Text size="sm" fw={700}>
              {t("بقیه‌ی ترافیک", "Everything else")}
            </Text>
            {dir}
            <Badge
              variant="light"
              color={defRule.balancerTag ? "grape" : "teal"}
              className="ltr"
              style={{ textTransform: "none" }}
            >
              {defRule.balancerTag
                ? t("خودکار: ", "auto: ") + def.selector.join(", ")
                : defRule.outboundTag}
            </Badge>
          </Group>
        </Card>
      )}
      {edit && (
        <RuleEditor
          rule={edit.rule}
          outTags={outTags}
          balancerTags={balancerTags}
          inTags={inTags}
          onClose={() => setEdit(null)}
          onSave={(r) => {
            if (edit.index < 0) set([...rules, r]);
            else set(rules.map((x, n) => (n === edit.index ? r : x)));
            setEdit(null);
          }}
        />
      )}
    </Stack>
  );
}

/** Picks users by name; the rule stores their ids, as Xray knows them. */
function UserPicker({
  ids,
  names,
  onChange,
}: {
  ids: string[];
  names: Record<string, string>;
  onChange: (ids: string[], names: Record<string, string>) => void;
}) {
  const { t } = useI18n();
  const [search, setSearch] = useState("");
  const [q] = useDebouncedValue(search, 250);
  const found = useQuery({
    queryKey: ["users", "pick", q],
    queryFn: () =>
      get<List<User>>(`/users?search=${encodeURIComponent(q)}&limit=15`),
    enabled: q.length > 0,
  });
  const opts = [
    ...ids.map((id) => ({ value: id, label: names[id] ?? `#${id}` })),
    ...(found.data?.items ?? [])
      .filter((u) => !ids.includes(String(u.id)))
      .map((u) => ({ value: String(u.id), label: u.username })),
  ];
  return (
    <MultiSelect
      label={t("کاربرها", "Users")}
      description={t(
        "فقط ترافیک این کاربرها با این قانون می‌خورد (مثلاً کاربران VIP از خروجی بهتر)",
        "Only these users’ traffic matches (for example VIP users through a better exit)",
      )}
      searchable
      searchValue={search}
      onSearchChange={setSearch}
      data={opts}
      value={ids}
      placeholder={t("نام کاربر را بنویس", "Type a username")}
      nothingFoundMessage={q ? t("پیدا نشد", "Not found") : undefined}
      onChange={(v) => {
        const next = { ...names };
        for (const o of opts) if (v.includes(o.value)) next[o.value] = o.label;
        for (const k of Object.keys(next)) if (!v.includes(k)) delete next[k];
        onChange(v, next);
      }}
    />
  );
}

function RuleEditor({
  rule,
  outTags,
  balancerTags,
  inTags,
  onSave,
  onClose,
}: {
  rule: Json;
  outTags: string[];
  balancerTags: string[];
  inTags: string[];
  onSave: (r: Json) => void;
  onClose: () => void;
}) {
  const { t } = useI18n();
  const mobile = useMediaQuery("(max-width: 48em)");
  const [r, setR] = useState<Json>({ type: "field", ...rule });
  const b = { value: r, onChange: setR };
  const geoHint = t(
    "مثل geosite:category-ir، domain:example.com، full:a.com، regexp:… یا keyword:…",
    "Such as geosite:category-ir, domain:example.com, full:a.com, regexp:… or keyword:…",
  );
  const targets = [
    ...outTags.map((x) => ({ value: "o:" + x, label: x })),
    ...balancerTags.map((x) => ({ value: "b:" + x, label: `⚡ ${x}` })),
  ];
  const target = r.balancerTag
    ? "b:" + r.balancerTag
    : r.outboundTag
      ? "o:" + r.outboundTag
      : null;
  return (
    <Modal
      opened
      onClose={onClose}
      fullScreen={mobile}
      size="lg"
      title={t("قانون مسیریابی", "Routing rule")}
    >
      <Stack>
        <SimpleGrid cols={{ base: 1, sm: 2 }}>
          <TextF
            {...b}
            path="ruleTag"
            label={t("نام قانون", "Rule name")}
            placeholder="block-ads"
          />
          <Select
            label={t("خروجی", "Outbound")}
            data={targets}
            value={target}
            allowDeselect={false}
            onChange={(v) => {
              if (!v) return;
              const next = { ...r };
              delete next.outboundTag;
              delete next.balancerTag;
              if (v.startsWith("b:")) next.balancerTag = v.slice(2);
              else next.outboundTag = v.slice(2);
              setR(next);
            }}
          />
        </SimpleGrid>
        <MultiF
          {...b}
          path="inboundTag"
          label={t("اینباندها", "Inbounds")}
          placeholder={t("همه", "Any")}
          data={inTags}
        />
        <UserPicker
          ids={(r.user ?? []).map(String)}
          names={r._asp?.users ?? {}}
          onChange={(ids, names) => {
            let next = setPath(r, "user", ids.length ? ids : undefined);
            next = setPath(next, "_asp.users", ids.length ? names : undefined);
            if (next._asp && !Object.keys(next._asp).length) delete next._asp;
            setR(next);
          }}
        />
        <TagsF
          {...b}
          path="domain"
          label={t("دامنه‌ها", "Domains")}
          help={geoHint}
          data={[
            "geosite:category-ir",
            "geosite:category-ads-all",
            "geosite:google",
            "geosite:openai",
            "geosite:netflix",
            "geosite:telegram",
            "geosite:private",
          ]}
        />
        <TagsF
          {...b}
          path="ip"
          label={t("IP مقصد", "Destination IPs")}
          help={t(
            "CIDR یا geoip:ir، geoip:private، geoip:telegram",
            "CIDR or geoip:ir, geoip:private, geoip:telegram",
          )}
          data={["geoip:ir", "geoip:private", "geoip:cn", "geoip:telegram"]}
        />
        <SimpleGrid cols={{ base: 1, sm: 2 }}>
          <TextF
            {...b}
            path="port"
            label={t("پورت مقصد", "Destination port")}
            placeholder="53,443,1000-2000"
          />
          <TextF
            {...b}
            path="sourcePort"
            label={t("پورت مبدأ", "Source port")}
            placeholder="1000-2000"
          />
          <SelectF
            {...b}
            path="network"
            label={t("شبکه", "Network")}
            data={["tcp", "udp", "tcp,udp"]}
            clearable
            placeholder={t("هر دو", "Any")}
          />
          <MultiF
            {...b}
            path="protocol"
            label={t("پروتکل ترافیک", "Traffic protocol")}
            data={["http", "tls", "quic", "bittorrent"]}
            help={t("نیاز به sniffing دارد", "Needs sniffing")}
          />
        </SimpleGrid>
        <TagsF
          {...b}
          path="source"
          label={t("IP مبدأ (کاربر)", "Source IPs (client)")}
          placeholder="1.2.3.4/32, geoip:ir"
        />
        <TextF
          {...b}
          path="vlessRoute"
          label="VLESS route"
          placeholder="53,443,1000-2000"
          help={t(
            "بر اساس بخش route شناسه‌ی VLESS",
            "By the route part of the VLESS id",
          )}
        />
        <Group justify="flex-end">
          <Button variant="default" onClick={onClose}>
            {t("انصراف", "Cancel")}
          </Button>
          <Button
            variant="gradient"
            disabled={!r.outboundTag && !r.balancerTag}
            onClick={() => onSave(r)}
          >
            {t("تأیید", "Done")}
          </Button>
        </Group>
      </Stack>
    </Modal>
  );
}
