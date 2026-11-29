import {
  Alert,
  Box,
  Button,
  Card,
  Group,
  PasswordInput,
  PinInput,
  Stack,
  Text,
  TextInput,
  Title,
} from "@mantine/core";
import {
  IconAlertCircle,
  IconCertificate,
  IconGauge,
  IconLock,
  IconRouteAltLeft,
  IconServer2,
  IconShieldCheck,
  IconUser,
} from "@tabler/icons-react";
import { useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent, type ReactNode } from "react";
import { Brand, ThemeLangSwitch } from "../components/Layout";
import { post } from "../lib/api";
import { errorText } from "../lib/errors";
import { useI18n } from "../lib/i18n";

export function Login() {
  const i = useI18n();
  const { t } = i;
  const qc = useQueryClient();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [step, setStep] = useState<"password" | "code">("password");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [recovery, setRecovery] = useState(false);

  const done = () => qc.invalidateQueries({ queryKey: ["me"] });

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      if (step === "password") {
        const res = await post<{ mfaRequired: boolean }>("/auth/login", {
          username,
          password,
        });
        if (res.mfaRequired) {
          setStep("code");
        } else {
          await done();
        }
      } else {
        await post("/auth/2fa", { code: code.trim() });
        await done();
      }
    } catch (err) {
      setError(errorText(err, i));
    } finally {
      setBusy(false);
    }
  };

  const features: [ReactNode, string, string, string][] = [
    [
      <IconServer2 size={18} />,
      "blue",
      t("نودها با یک دستور", "Nodes in one command"),
      t(
        "نصب، روشن و خاموش و ری‌استارت از همین پنل",
        "Install, switch on and off and restart from here",
      ),
    ],
    [
      <IconGauge size={18} />,
      "teal",
      t("محدودیت لحظه‌ای", "Live limits"),
      t(
        "حجم، تاریخ، سرعت و IP روی خود نود، بدون یک بایت اضافه",
        "Traffic, dates, speed and IPs on the node itself, not a byte over",
      ),
    ],
    [
      <IconRouteAltLeft size={18} />,
      "orange",
      t("WARP و Psiphon", "WARP and Psiphon"),
      t(
        "خروجی از هر کشور با تست پینگ و جابه‌جایی خودکار",
        "Exit in any country, with ping tests and automatic failover",
      ),
    ],
    [
      <IconCertificate size={18} />,
      "green",
      t("گواهی خودکار", "Automatic certificates"),
      t(
        "Let’s Encrypt برای پنل، اشتراک و اینباندها",
        "Let’s Encrypt for the panel, subscriptions and inbounds",
      ),
    ],
  ];

  return (
    <div className="login-wrap">
      <div
        className="login-orb"
        style={{
          background: "var(--mantine-color-brand-7)",
          top: "-200px",
          insetInlineStart: "-160px",
          opacity: 0.3,
        }}
      />
      <div
        className="login-orb"
        style={{
          background: "var(--asp-second, var(--mantine-color-teal-7))",
          bottom: "-220px",
          insetInlineEnd: "-160px",
          opacity: 0.2,
        }}
      />
      <div className="login-split">
        <div className="login-poster">
          <div className="orbit" aria-hidden>
            <span />
            <span>
              <i />
            </span>
            <span>
              <i />
            </span>
          </div>
          <Brand />
          <Box maw={420} style={{ position: "relative" }}>
            <Text
              size="xs"
              fw={800}
              c="var(--asp-accent-text)"
              style={{ letterSpacing: ".14em" }}
              mb="sm"
            >
              {t("پنل مدیریت VPN", "VPN CONTROL PANEL")}
            </Text>
            <h1>
              {t("همه‌ی سرورها،", "Every server,")}
              <br />
              <span className="gradient-text">{t("یک جا.", "one place.")}</span>
            </h1>
            <Text c="dimmed" mt="md" size="sm">
              {t(
                "کاربرها، نودها و مسیر ترافیک را از یک پنل سریع و امن مدیریت کن.",
                "Run users, nodes and traffic routes from one fast, secure panel.",
              )}
            </Text>
          </Box>
          <Stack gap="md" style={{ position: "relative" }}>
            {features.map(([icon, tint, title, hint]) => (
              <div key={title} className="login-feature">
                <span className={`tile tile-${tint}`}>{icon}</span>
                <div>
                  <Text size="sm" fw={700}>
                    {title}
                  </Text>
                  <Text size="xs" c="dimmed">
                    {hint}
                  </Text>
                </div>
              </div>
            ))}
          </Stack>
        </div>
        <div className="login-form">
          <Group justify="space-between" mb="xl">
            <Box hiddenFrom="md">
              <Brand />
            </Box>
            <Box visibleFrom="md" />
            <ThemeLangSwitch />
          </Group>
          <Card p={{ base: "lg", sm: 32 }} radius="xl" shadow="xl">
            <form onSubmit={submit}>
              <Stack gap="md">
                <div>
                  <Title order={2} fz={26}>
                    {step === "password" ? (
                      <>
                        {t("خوش ", "Welcome ")}
                        <span className="gradient-text">
                          {t("آمدی", "back")}
                        </span>
                      </>
                    ) : (
                      t("تأیید دومرحله‌ای", "Two-step verification")
                    )}
                  </Title>
                  <Text c="dimmed" size="sm" mt={6}>
                    {step === "password"
                      ? t(
                          "برای مدیریت پنل وارد حساب خودت شو.",
                          "Sign in to manage your panel.",
                        )
                      : recovery
                        ? t(
                            "یکی از کدهای بازیابی را وارد کن.",
                            "Enter one of your recovery codes.",
                          )
                        : t(
                            "کد ۶ رقمی برنامه‌ی احراز هویت را وارد کن.",
                            "Enter the 6-digit code from your authenticator app.",
                          )}
                  </Text>
                </div>

                {error && (
                  <Alert
                    color="red"
                    variant="light"
                    icon={<IconAlertCircle size={18} />}
                    radius="md"
                    py="xs"
                  >
                    {error}
                  </Alert>
                )}

                {step === "password" ? (
                  <>
                    <TextInput
                      label={t("نام کاربری", "Username")}
                      value={username}
                      onChange={(e) => setUsername(e.currentTarget.value)}
                      leftSection={<IconUser size={17} />}
                      autoComplete="username"
                      size="md"
                      required
                      autoFocus
                      classNames={{ input: "ltr" }}
                    />
                    <PasswordInput
                      label={t("رمز عبور", "Password")}
                      value={password}
                      onChange={(e) => setPassword(e.currentTarget.value)}
                      leftSection={<IconLock size={17} />}
                      autoComplete="current-password"
                      size="md"
                      required
                    />
                  </>
                ) : recovery ? (
                  <TextInput
                    label={t("کد بازیابی", "Recovery code")}
                    value={code}
                    onChange={(e) => setCode(e.currentTarget.value)}
                    size="md"
                    autoFocus
                    classNames={{ input: "mono" }}
                  />
                ) : (
                  <Group justify="center" dir="ltr">
                    <PinInput
                      length={6}
                      type="number"
                      oneTimeCode
                      autoFocus
                      size="lg"
                      value={code}
                      onChange={setCode}
                    />
                  </Group>
                )}

                <Button
                  type="submit"
                  size="md"
                  variant="gradient"
                  loading={busy}
                  fullWidth
                  mt="xs"
                  leftSection={
                    step === "code" ? <IconShieldCheck size={18} /> : undefined
                  }
                >
                  {step === "password"
                    ? t("ورود", "Sign in")
                    : t("تأیید", "Verify")}
                </Button>
                {step === "code" && (
                  <Group justify="space-between">
                    <Button
                      variant="subtle"
                      size="xs"
                      color="gray"
                      onClick={() => {
                        setStep("password");
                        setCode("");
                        setError("");
                      }}
                    >
                      {t("بازگشت", "Back")}
                    </Button>
                    <Button
                      variant="subtle"
                      size="xs"
                      onClick={() => {
                        setRecovery(!recovery);
                        setCode("");
                      }}
                    >
                      {recovery
                        ? t("استفاده از کد برنامه", "Use app code")
                        : t("کد بازیابی دارم", "Use a recovery code")}
                    </Button>
                  </Group>
                )}
              </Stack>
            </form>
          </Card>
          <Text ta="center" size="xs" c="dimmed" mt="lg">
            {t(
              "نشست بعد از بی‌فعالیتی بسته می‌شود.",
              "Sessions close after a period of inactivity.",
            )}
          </Text>
        </div>
      </div>
    </div>
  );
}
