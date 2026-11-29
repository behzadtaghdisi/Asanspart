import {
  Alert,
  Badge,
  Box,
  Button,
  Card,
  Code,
  Group,
  SegmentedControl,
  SimpleGrid,
  Stack,
  Text,
  Textarea,
} from "@mantine/core";
import {
  IconAlertTriangle,
  IconCircleCheck,
  IconInfoCircle,
  IconRoute,
  IconWand,
} from "@tabler/icons-react";
import { useState } from "react";
import { CopyField, KV, PageHeader } from "../components/ui";
import { post } from "../lib/api";
import { useI18n } from "../lib/i18n";
import { useAction } from "../lib/queries";

interface Issue {
  severity: "error" | "warning" | "info";
  field?: string;
  code: string;
  message: string;
}
interface Analysis {
  kind: string;
  source?: string;
  error?: string;
  spec?: Record<string, any>;
  engine?: string;
  issues?: Issue[];
  xray?: unknown;
  singbox?: unknown;
  link?: string;
}

export default function Outbounds({ embedded }: { embedded?: boolean } = {}) {
  const i = useI18n();
  const { t } = i;
  const [input, setInput] = useState("");
  const [items, setItems] = useState<Analysis[] | null>(null);
  const parse = useAction(
    (text: string) =>
      post<{ items: Analysis[] }>("/tools/parse-outbound", { input: text }),
    { onDone: (r) => setItems(r.items) },
  );

  return (
    <>
      {!embedded && (
        <PageHeader
          icon={<IconRoute size={24} />}
          title={t("اوت‌باند", "Outbounds")}
          subtitle={t(
            "لینک یا کانفیگ بده؛ نوعش را تشخیص می‌دهد، جزئیات و مشکلاتش را نشان می‌دهد و کانفیگ هسته را می‌سازد",
            "Paste a link or config; it detects the type, shows the details and problems, and builds the core config",
          )}
        />
      )}
      <Card>
        <Textarea
          className="code-area"
          placeholder={
            'vless://…\nhysteria2://…\nss://…\nwireguard [Interface] …\n{"protocol": "vmess", …}'
          }
          autosize
          minRows={5}
          maxRows={14}
          value={input}
          onChange={(e) => setInput(e.currentTarget.value)}
        />
        <Group justify="space-between" mt="md">
          <Text size="xs" c="dimmed">
            {t(
              "VLESS، VMess، Trojan، Shadowsocks، Hysteria، TUIC، AnyTLS، Naive، SSH، WireGuard، SOCKS، HTTP، سابسکریپشن base64 و JSON خام Xray یا sing-box",
              "VLESS, VMess, Trojan, Shadowsocks, Hysteria, TUIC, AnyTLS, Naive, SSH, WireGuard, SOCKS, HTTP, base64 subscriptions and raw Xray or sing-box JSON",
            )}
          </Text>
          <Button
            variant="gradient"
            leftSection={<IconWand size={17} />}
            disabled={!input.trim()}
            loading={parse.isPending}
            onClick={() => parse.mutate(input)}
          >
            {t("تشخیص", "Analyze")}
          </Button>
        </Group>
      </Card>

      {items && (
        <Stack mt="md" gap="md">
          {items.length === 0 && (
            <Alert color="orange" variant="light">
              {t("چیزی پیدا نشد", "Nothing recognized")}
            </Alert>
          )}
          {items.map((a, k) => (
            <ResultCard key={k} a={a} />
          ))}
          <Alert
            variant="light"
            color="brand"
            icon={<IconInfoCircle size={18} />}
          >
            {t(
              "ذخیره‌ی اوت‌باند و استفاده‌اش در مسیریابی نودها در مرحله‌ی بعد اضافه می‌شود.",
              "Saving outbounds and using them in node routing comes in the next stage.",
            )}
          </Alert>
        </Stack>
      )}
    </>
  );
}

function ResultCard({ a }: { a: Analysis }) {
  const i = useI18n();
  const { t } = i;
  const [view, setView] = useState<"details" | "xray" | "singbox">("details");
  const s = a.spec;
  const errors = (a.issues ?? []).filter((x) => x.severity === "error");
  if (a.error || !s)
    return (
      <Card>
        <Alert
          color="red"
          variant="light"
          icon={<IconAlertTriangle size={18} />}
          title={t("قابل خواندن نیست", "Could not read this")}
        >
          <Text size="sm">{a.error}</Text>
          {a.source && (
            <Text size="xs" c="dimmed" className="mono" mt={6} truncate>
              {a.source}
            </Text>
          )}
        </Alert>
      </Card>
    );
  const tr = s.transport;
  const tls = s.tls;
  return (
    <Card>
      <Group justify="space-between" mb="md" wrap="wrap">
        <Group gap="sm">
          <Badge size="lg" variant="gradient">
            {s.protocol}
          </Badge>
          <Text fw={800}>{s.remark || `${s.server}:${s.port}`}</Text>
          {errors.length === 0 ? (
            <Badge color="teal" leftSection={<IconCircleCheck size={12} />}>
              {t("سالم", "Valid")}
            </Badge>
          ) : (
            <Badge color="red">
              {t(`${i.num(errors.length)} خطا`, `${errors.length} errors`)}
            </Badge>
          )}
          {a.engine && (
            <Badge variant="outline" color="gray">
              {t("هسته: ", "core: ")}
              {a.engine}
            </Badge>
          )}
        </Group>
        <SegmentedControl
          size="xs"
          value={view}
          onChange={(v) => setView(v as typeof view)}
          data={[
            { value: "details", label: t("جزئیات", "Details") },
            { value: "xray", label: "Xray" },
            { value: "singbox", label: "sing-box" },
          ]}
        />
      </Group>

      {(a.issues ?? []).length > 0 && (
        <Stack gap={6} mb="md">
          {a.issues!.map((x, k) => (
            <Alert
              key={k}
              p="xs"
              variant="light"
              color={
                x.severity === "error"
                  ? "red"
                  : x.severity === "warning"
                    ? "orange"
                    : "blue"
              }
            >
              <Text size="xs">
                {x.field && (
                  <Code mx={4} className="ltr">
                    {x.field}
                  </Code>
                )}
                {x.message}
              </Text>
            </Alert>
          ))}
        </Stack>
      )}

      {view === "details" ? (
        <SimpleGrid cols={{ base: 1, md: 2 }} spacing="xl">
          <Box>
            <KV label={t("سرور", "Server")}>
              <span className="mono">
                {s.server}:{s.ports || s.port}
              </span>
            </KV>
            {s.uuid && (
              <KV label="UUID">
                <span className="mono">{s.uuid}</span>
              </KV>
            )}
            {s.password && (
              <KV label={t("رمز", "Password")}>
                <span className="mono">{String(s.password).slice(0, 24)}</span>
              </KV>
            )}
            {s.method && <KV label={t("روش", "Method")}>{s.method}</KV>}
            {s.flow && <KV label="Flow">{s.flow}</KV>}
            {tr && (
              <KV label={t("انتقال", "Transport")}>
                {tr.type}
                {tr.path ? ` · ${tr.path}` : ""}
                {tr.serviceName ? ` · ${tr.serviceName}` : ""}
                {tr.mode ? ` · ${tr.mode}` : ""}
              </KV>
            )}
            {tr?.host && <KV label="Host">{tr.host}</KV>}
          </Box>
          <Box>
            <KV label={t("امنیت", "Security")}>
              {tls ? (tls.reality ? "REALITY" : "TLS") : t("ندارد", "none")}
            </KV>
            {tls?.serverName && <KV label="SNI">{tls.serverName}</KV>}
            {tls?.fingerprint && <KV label="Fingerprint">{tls.fingerprint}</KV>}
            {tls?.alpn?.length > 0 && (
              <KV label="ALPN">{tls.alpn.join(", ")}</KV>
            )}
            {tls?.publicKey && (
              <KV label="Public key">
                <span className="mono">
                  {String(tls.publicKey).slice(0, 22)}…
                </span>
              </KV>
            )}
            {tls?.shortId && <KV label="Short ID">{tls.shortId}</KV>}
            {tls?.insecure && <KV label="allowInsecure">{t("بله", "yes")}</KV>}
          </Box>
          {a.link && (
            <Box style={{ gridColumn: "1 / -1" }}>
              <CopyField
                label={t("لینک استاندارد", "Normalized link")}
                value={a.link}
              />
            </Box>
          )}
        </SimpleGrid>
      ) : (
        <Box pos="relative">
          <Code
            block
            className="ltr"
            style={{ maxHeight: 420, overflow: "auto", fontSize: 12 }}
          >
            {JSON.stringify(view === "xray" ? a.xray : a.singbox, null, 2) ??
              t("این هسته پشتیبانی نمی‌کند", "Not supported by this core")}
          </Code>
        </Box>
      )}
    </Card>
  );
}
