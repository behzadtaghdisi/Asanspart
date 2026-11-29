import {
  Alert,
  Badge,
  Box,
  Button,
  Card,
  Group,
  ScrollArea,
  SimpleGrid,
  Skeleton,
  Stack,
  Tabs,
  Text,
  UnstyledButton,
} from "@mantine/core";
import {
  IconAlertCircle,
  IconCircleCheck,
  IconDeviceFloppy,
  IconLink,
  IconRestore,
  IconRoute,
  IconRouteAltLeft,
  IconServer2,
  IconWorld,
} from "@tabler/icons-react";
import { useQuery } from "@tanstack/react-query";
import { useEffect, useMemo, useState } from "react";
import { useSearchParams } from "react-router";
import { Empty, PageHeader } from "../components/ui";
import {
  OutboundsPanel,
  RoutingPanel,
  defaultRoute,
  kindOf,
} from "../components/Routing";
import type { Json } from "../components/form/bind";
import { get, put } from "../lib/api";
import { errorText } from "../lib/errors";
import { useCan } from "../lib/auth";
import { useI18n } from "../lib/i18n";
import { useAction } from "../lib/queries";
import type { Asset, Node, Profile } from "../lib/types";
import LinkChecker from "./Outbounds";

export default function Routing() {
  const i = useI18n();
  const { t } = i;
  const can = useCan();
  const [params, setParams] = useSearchParams();
  const profiles = useQuery({
    queryKey: ["profiles"],
    queryFn: () => get<Profile[]>("/profiles"),
  });
  const nodes = useQuery({
    queryKey: ["nodes"],
    queryFn: () => get<Node[]>("/nodes"),
    refetchInterval: 15_000,
    enabled: can("nodes.view"),
  });
  const assets = useQuery({
    queryKey: ["assets"],
    queryFn: () => get<Asset[]>("/assets"),
  });
  const list = profiles.data ?? [];
  const selectedId = Number(params.get("profile")) || list[0]?.id;
  const profile = list.find((p) => p.id === selectedId);
  const [cfg, setCfg] = useState<Json | null>(null);
  const [tab, setTab] = useState<string | null>(params.get("tab") ?? "rules");

  useEffect(() => {
    setCfg(profile ? (structuredClone(profile.config) as Json) : null);
  }, [profile?.id, profile?.config]); // eslint-disable-line react-hooks/exhaustive-deps

  const dirty = useMemo(
    () =>
      !!profile &&
      !!cfg &&
      JSON.stringify(cfg) !== JSON.stringify(profile.config),
    [cfg, profile],
  );
  const save = useAction(
    () => put(`/profiles/${profile!.id}`, { name: profile!.name, config: cfg }),
    {
      invalidate: ["profiles", "nodes"],
      success: t(
        "ذخیره شد؛ نودها در همگام‌سازی بعدی به‌روز می‌شوند",
        "Saved; nodes update at the next sync",
      ),
    },
  );
  const pick = (id: number) => {
    const p = new URLSearchParams(params);
    p.set("profile", String(id));
    setParams(p, { replace: true });
  };
  const profileNodes = (nodes.data ?? []).filter(
    (n) => n.profileId === profile?.id,
  );
  const up = profileNodes.filter((n) => n.connected && !n.stopped).length;
  const def = cfg ? defaultRoute(cfg) : null;
  const outs: Json[] = cfg?.outbounds ?? [];
  const defOut =
    def?.mode === "auto" ? null : outs.find((o) => o.tag === def?.tag);

  return (
    <>
      <PageHeader
        icon={<IconRouteAltLeft size={24} />}
        title={t("اوت‌باند و مسیریابی", "Outbounds & routing")}
        subtitle={t(
          "ترافیک کاربران را از سرورهای دیگر، WARP یا Psiphon بیرون بفرست",
          "Send your users’ traffic out through other servers, WARP or Psiphon",
        )}
      />
      {profiles.isLoading ? (
        <Skeleton h={160} radius="lg" />
      ) : !list.length ? (
        <Empty
          title={t("هنوز پروفایلی نیست", "No profiles yet")}
          hint={t(
            "اول در «پروفایل و اینباند» یک پروفایل بساز.",
            "Create a profile under “Profiles” first.",
          )}
        />
      ) : (
        <Stack gap="md">
          <SimpleGrid cols={{ base: 1, md: 2 }} spacing="md">
            <Card>
              <Text fw={800} mb="sm">
                {t("پروفایل", "Profile")}
              </Text>
              <ScrollArea type="never">
                <Group gap="sm" wrap="nowrap">
                  {list.map((p) => (
                    <UnstyledButton
                      key={p.id}
                      className={`pick-chip${p.id === selectedId ? " on" : ""}`}
                      onClick={() => pick(p.id)}
                    >
                      <Group gap={6} wrap="nowrap">
                        <Text fw={700} size="sm">
                          {p.name}
                        </Text>
                        {p.id === selectedId && <IconCircleCheck size={15} />}
                      </Group>
                      <Text size="xs" c="dimmed">
                        {t(`${i.num(p.nodeCount)} نود`, `${p.nodeCount} nodes`)}
                      </Text>
                    </UnstyledButton>
                  ))}
                </Group>
              </ScrollArea>
            </Card>
            <Card className="status-hero">
              <Group gap="md" wrap="nowrap" align="flex-start">
                <span className="tile tile-brand tile-lg">
                  <IconRoute size={22} />
                </span>
                <Box style={{ minWidth: 0 }}>
                  <Text fw={800} c="var(--asp-accent-text)">
                    {profileNodes.length
                      ? up === profileNodes.length
                        ? t("فعال", "Active")
                        : t(
                            `${i.num(up)} از ${i.num(profileNodes.length)} نود وصل`,
                            `${up} of ${profileNodes.length} nodes up`,
                          )
                      : t("روی هیچ نودی نیست", "Not on any node")}
                  </Text>
                  <Group gap={6} mt={6} wrap="nowrap">
                    <IconServer2 size={14} />
                    <Text size="sm" c="dimmed" truncate>
                      {profileNodes.map((n) => n.name).join("، ") || "—"}
                    </Text>
                  </Group>
                  <Group gap={6} mt={4} wrap="nowrap">
                    <IconWorld size={14} />
                    <Text size="sm" fw={600} truncate>
                      {t("بقیه‌ی ترافیک: ", "Unmatched traffic: ")}
                      {def?.mode === "auto"
                        ? t(
                            `خودکار بین ${def.selector.join("، ")}`,
                            `automatic among ${def.selector.join(", ")}`,
                          )
                        : defOut
                          ? `${defOut.tag}${kindOf(defOut) === "direct" ? "" : ""}`
                          : "—"}
                    </Text>
                  </Group>
                </Box>
              </Group>
            </Card>
          </SimpleGrid>

          {cfg && (
            <Tabs value={tab} onChange={setTab} keepMounted={false}>
              <Tabs.List>
                <Tabs.Tab value="rules" leftSection={<IconRoute size={15} />}>
                  {t("قانون‌ها", "Rules")}
                  <Badge size="xs" variant="light" ms={6}>
                    {i.num(
                      (cfg.routing?.rules ?? []).filter(
                        (r: Json) => !r._asp?.default,
                      ).length,
                    )}
                  </Badge>
                </Tabs.Tab>
                <Tabs.Tab
                  value="outbounds"
                  leftSection={<IconWorld size={15} />}
                >
                  {t("اوت‌باندها", "Outbounds")}
                  <Badge size="xs" variant="light" ms={6}>
                    {i.num(outs.length)}
                  </Badge>
                </Tabs.Tab>
                <Tabs.Tab value="check" leftSection={<IconLink size={15} />}>
                  {t("بررسی لینک", "Link checker")}
                </Tabs.Tab>
              </Tabs.List>
              <Tabs.Panel value="rules" pt="md">
                <RoutingPanel
                  cfg={cfg}
                  setCfg={setCfg}
                  assets={assets.data ?? []}
                />
              </Tabs.Panel>
              <Tabs.Panel value="outbounds" pt="md">
                <OutboundsPanel
                  cfg={cfg}
                  setCfg={setCfg}
                  nodes={nodes.data ?? []}
                  profileNodes={profileNodes}
                />
              </Tabs.Panel>
              <Tabs.Panel value="check" pt="md">
                <LinkChecker embedded />
              </Tabs.Panel>
            </Tabs>
          )}
          {save.error != null && (
            <Alert
              color="red"
              variant="light"
              icon={<IconAlertCircle size={18} />}
            >
              {errorText(save.error, i)}
            </Alert>
          )}
        </Stack>
      )}
      {dirty && (
        <div className="save-bar">
          <Text size="sm" fw={700}>
            {t("تغییرات ذخیره نشده", "Unsaved changes")}
          </Text>
          <Group gap="xs">
            <Button
              variant="default"
              size="sm"
              leftSection={<IconRestore size={16} />}
              onClick={() => setCfg(structuredClone(profile!.config) as Json)}
            >
              {t("برگرداندن", "Discard")}
            </Button>
            <Button
              variant="gradient"
              size="sm"
              leftSection={<IconDeviceFloppy size={16} />}
              loading={save.isPending}
              onClick={() => save.mutate(undefined)}
            >
              {t("ذخیره", "Save")}
            </Button>
          </Group>
        </div>
      )}
    </>
  );
}
