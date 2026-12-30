import { cookies } from "next/headers";
import { redirect } from "next/navigation";
import { AuthForm } from "@/components/AuthForm";

export const dynamic = "force-dynamic";
import { getDictionary, getMessages, isLocale } from "@/lib/i18n";

export default function LoginPage({ params }: { params: { locale: string } }) {
  const locale = isLocale(params.locale) ? params.locale : "ar";
  if (cookies().get("esa_token")?.value) {
    redirect(`/${locale}`);
  }
  const t = getDictionary(locale);
  const messages = getMessages(locale === "en" ? "en" : "ar");
  return <AuthForm messages={messages} />;
}
