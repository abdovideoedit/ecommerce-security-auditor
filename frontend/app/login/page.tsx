import { cookies } from "next/headers";
import { redirect } from "next/navigation";
import { AuthForm } from "@/components/AuthForm";
import { getDictionary, getMessages, isLocale } from "@/lib/i18n";

export default function LoginPage() {
  if (cookies().get("esa_token")?.value) {
    redirect("/");
  }
  const locale = isLocale(cookies().get("esa_locale")?.value) ? cookies().get("esa_locale")!.value : "ar";
  const t = getDictionary(locale === "en" ? "en" : "ar");
  const messages = getMessages(locale === "en" ? "en" : "ar");
  return <AuthForm messages={messages} />;
}
