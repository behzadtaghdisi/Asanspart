import {
  ActionIcon,
  Alert,
  Badge,
  Button,
  Card,
  Group,
  Menu,
  Modal,
  ScrollArea,
  SimpleGrid,
  Stack,
  Tabs,
  Text,
  Textarea,
  TextInput,
} from "@mantine/core";
import { useMediaQuery } from "@mantine/hooks";
import {
  IconAlertCircle,
  IconBraces,
  IconCopy,
  IconDots,
  IconEdit,
  IconPlus,
  IconServer2,
  IconTrash,
} from "@tabler/icons-react";
import { useState } from "react";
import { post, put } from "../lib/api";
import { errorText, notifyError } from "../lib/errors";
import { useI18n } from "../lib/i18n";
import { useAction } from "../lib/queries";
import type { Asset, Profile } from "../lib/types";
import { type Json } from "./form/bind";
import {
  InboundEditor,
  MANAGED,
  TEMPLATES,
  problems,
  summary,
} from "./InboundEditor";
import { NEW_CONFIG } from "./Routing";
export { NEW_CONFIG };

export function ProfileEditor({
  profile,
  onClose,
}: {
  profile?: Profile;
  assets?: Asset[];
  onClose: () => void;
}) {
  const i = useI18n();
  const { t } = i;
  const mobile = useMediaQuery("(max-width: 48em)");
  const [name, setName] = useState(profile?.name ?? "");
  const [cfg, setCfg] = useState<Json>(
    () => (profile?.config as Json) ?? NEW_CONFIG,
  );
  const [tab, setTab] = useState<string | null>("inbounds");
  const [text, setText] = useState("");
  const [textError, setTextError] = useState("");
  const [editing, setEditing] = useState<{ index: number; raw: Json } | null>(
    null,
  );
  const [busy, setBusy] = useState(false);
  const inbounds: Json[] = cfg.inbounds ?? [];
  const tags = inbounds.map((x) => x.tag);
  const issueCount =
    inbounds.reduce(
      (n, x) => n + (MANAGED.includes(x.protocol) ? problems(x, t).length : 0),
      0,
    ) + tags.filter((x, k) => tags.indexOf(x) !== k).length;

  const save = useAction(
    (body: unknown) =>
      profile ? put(`/profiles/${profile.id}`, body) : post("/profiles", body),
    {
      invalidate: ["profiles", "inbounds", "nodes"],
      success: t(
        "ذخیره شد؛ نودها در همگام‌سازی بعدی به‌روز می‌شوند",
        "Saved; nodes update at the next sync",
      ),
      onDone: onClose,
    },
  );

  const switchTab = (next: string | null) => {
    if (tab === "json" && next !== "json") {
      try {
        setCfg(JSON.parse(text));
        setTextError("");
      } catch (e) {
        setTextError((e as Error).message);
        return;
      }
    }
    if (next === "json") setText(JSON.stringify(cfg, null, 2));
    setTab(next);
  };
  const submit = () => {
    if (tab === "json") {
      try {
        save.mutate({ name, config: JSON.parse(text) });
      } catch (e) {
        setTextError((e as Error).message);
      }
      return;
    }
    save.mutate({ name, config: cfg });
  };
  const setInbounds = (list: Json[]) => setCfg({ ...cfg, inbounds: list });
  const unique = (base: string) => {
    let tag = base;
    for (let n = 2; tags.includes(tag); n++) tag = `${base}-${n}`;
    return tag;
  };

  return (
    <Modal
      opened
      onClose={onClose}
      fullScreen={mobile}
      size={1040}
      title={
        profile
          ? t(`ویرایش ${profile.name}`, `Edit ${profile.name}`)
          : t("پروفایل جدید", "New profile")
      }
    >
      <Stack>
        <TextInput
          label={t("نام پروفایل", "Profile name")}
          required
          value={name}
          onChange={(e) => setName(e.currentTarget.value)}
          maw={420}
        />
        <Tabs value={tab} onChange={switchTab} variant="pills" radius="md">
          <ScrollArea type="never">
            <Tabs.List style={{ flexWrap: "nowrap" }}>
              <Tabs.Tab
                value="inbounds"
                leftSection={<IconServer2 size={15} />}
                rightSection={
                  <Badge size="xs" variant="light">
                    {inbounds.length}
                  </Badge>
                }
              >
                {t("اینباندها", "Inbounds")}
              </Tabs.Tab>
              <Tabs.Tab value="json" leftSection={<IconBraces size={15} />}>
                JSON
              </Tabs.Tab>
            </Tabs.List>
          </ScrollArea>

          <Tabs.Panel value="inbounds" pt="md">
            <Stack gap="sm">
              <Text size="xs" c="dimmed">
                {t(
                  "اوت‌باندها (WARP، Psiphon، سرورهای دیگر) و قانون‌های مسیریابی صفحه‌ی خودشان را دارند: «اوت‌باند و مسیریابی».",
                  "Outbounds (WARP, Psiphon, other servers) and routing rules have their own page: “Outbounds & routing”.",
                )}
              </Text>
              {inbounds.length === 0 && (
                <Text size="sm" c="dimmed">
                  {t(
                    "هنوز اینباندی نیست. از «افزودن اینباند» یک قالب انتخاب کن.",
                    "No inbounds yet. Pick a template from “Add an inbound”.",
                  )}
                </Text>
              )}
              <SimpleGrid cols={{ base: 1, md: 2 }} spacing="sm">
                {inbounds.map((x, k) => {
                  const managed = MANAGED.includes(x.protocol);
                  const n = managed
                    ? problems(x, t).length +
                      (tags.indexOf(x.tag) !== k ? 1 : 0)
                    : 0;
                  return (
                    <Card
                      key={k}
                      p="md"
                      className="row-click"
                      onClick={() =>
                        managed && setEditing({ index: k, raw: x })
                      }
                    >
                      <Group justify="space-between" wrap="nowrap">
                        <Group gap="sm" wrap="nowrap" style={{ minWidth: 0 }}>
                          <div className="proto-tile">
                            {String(x.protocol).slice(0, 2).toUpperCase()}
                          </div>
                          <div style={{ minWidth: 0 }}>
                            <Text fw={800} className="ltr" truncate>
                              {x.tag || "—"}
                            </Text>
                            <Text size="xs" c="dimmed" className="ltr">
                              {x.protocol} · {summary(x)}
                            </Text>
                          </div>
                        </Group>
                        <Group
                          gap={4}
                          wrap="nowrap"
                          onClick={(e) => e.stopPropagation()}
                        >
                          {n > 0 && (
                            <Badge color="red" variant="light" size="sm">
                              {t(`${i.num(n)} مشکل`, `${n} issues`)}
                            </Badge>
                          )}
                          {!managed && (
                            <Badge variant="outline" size="sm">
                              JSON
                            </Badge>
                          )}
                          <Menu position="bottom-end">
                            <Menu.Target>
                              <ActionIcon aria-label="menu">
                                <IconDots size={16} />
                              </ActionIcon>
                            </Menu.Target>
                            <Menu.Dropdown>
                              {managed && (
                                <Menu.Item
                                  leftSection={<IconEdit size={15} />}
                                  onClick={() =>
                                    setEditing({ index: k, raw: x })
                                  }
                                >
                                  {t("ویرایش", "Edit")}
                                </Menu.Item>
                              )}
                              <Menu.Item
                                leftSection={<IconCopy size={15} />}
                                onClick={() =>
                                  setInbounds([
                                    ...inbounds,
                                    {
                                      ...structuredClone(x),
                                      tag: unique(`${x.tag}-copy`),
                                      port: Number(x.port) + 1,
                                    },
                                  ])
                                }
                              >
                                {t("کپی", "Duplicate")}
                              </Menu.Item>
                              <Menu.Item
                                color="red"
                                leftSection={<IconTrash size={15} />}
                                onClick={() =>
                                  setInbounds(
                                    inbounds.filter((_, n) => n !== k),
                                  )
                                }
                              >
                                {t("حذف", "Remove")}
                              </Menu.Item>
                            </Menu.Dropdown>
                          </Menu>
                        </Group>
                      </Group>
                    </Card>
                  );
                })}
              </SimpleGrid>
              <Group>
                <Menu position="bottom-start" width={320}>
                  <Menu.Target>
                    <Button
                      variant="gradient"
                      leftSection={<IconPlus size={16} />}
                      loading={busy}
                    >
                      {t("افزودن اینباند", "Add an inbound")}
                    </Button>
                  </Menu.Target>
                  <Menu.Dropdown>
                    <Menu.Label>
                      {t(
                        "یک قالب انتخاب کن؛ کلیدها خودکار ساخته می‌شوند",
                        "Pick a template; keys are generated",
                      )}
                    </Menu.Label>
                    {TEMPLATES.map((tpl) => (
                      <Menu.Item
                        key={tpl.key}
                        onClick={async () => {
                          setBusy(true);
                          try {
                            setEditing({
                              index: -1,
                              raw: await tpl.make(unique(tpl.key)),
                            });
                          } catch (e) {
                            notifyError(e, i);
                          } finally {
                            setBusy(false);
                          }
                        }}
                      >
                        <Text size="sm" fw={600}>
                          {i.lang === "fa" ? tpl.fa : tpl.en}
                        </Text>
                        {tpl.hint && (
                          <Text size="xs" c="dimmed">
                            {i.lang === "fa" ? tpl.hint[0] : tpl.hint[1]}
                          </Text>
                        )}
                      </Menu.Item>
                    ))}
                  </Menu.Dropdown>
                </Menu>
              </Group>
            </Stack>
          </Tabs.Panel>

          <Tabs.Panel value="json" pt="md">
            <Textarea
              className="code-area"
              autosize
              minRows={18}
              maxRows={30}
              spellCheck={false}
              value={text}
              onChange={(e) => setText(e.currentTarget.value)}
              error={textError || undefined}
            />
            <Text size="xs" c="dimmed" mt="xs">
              {t(
                "بخش api و آمار را نود خودش اضافه می‌کند. کلیدهای _asp مال پنل‌اند و به Xray نمی‌روند.",
                "The node adds the api and stats sections itself. _asp keys belong to the panel and do not reach Xray.",
              )}
            </Text>
          </Tabs.Panel>
        </Tabs>

        {save.error != null && (
          <Alert
            color="red"
            variant="light"
            icon={<IconAlertCircle size={18} />}
          >
            {errorText(save.error, i)}
          </Alert>
        )}
        <Group justify="space-between">
          <Text size="sm" c={issueCount ? "red.4" : "dimmed"}>
            {issueCount
              ? t(
                  `${i.num(issueCount)} مشکل باید برطرف شود`,
                  `${issueCount} issues to fix`,
                )
              : ""}
          </Text>
          <Group>
            <Button variant="default" onClick={onClose}>
              {t("انصراف", "Cancel")}
            </Button>
            <Button
              variant="gradient"
              loading={save.isPending}
              disabled={!name.trim() || (tab !== "json" && issueCount > 0)}
              onClick={submit}
            >
              {t("ذخیره", "Save")}
            </Button>
          </Group>
        </Group>
      </Stack>

      {editing && (
        <InboundEditor
          initial={editing.raw}
          takenTags={tags.filter((_, k) => k !== editing.index)}
          onClose={() => setEditing(null)}
          onSave={(raw) => {
            if (editing.index < 0) setInbounds([...inbounds, raw]);
            else
              setInbounds(
                inbounds.map((x, k) => (k === editing.index ? raw : x)),
              );
            setEditing(null);
          }}
        />
      )}
    </Modal>
  );
}
