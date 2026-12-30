import en from "@/messages/en.json";
import ar from "@/messages/ar.json";

export type Locale = "ar" | "en";
export const locales: Locale[] = ["ar", "en"];

const dictionaries: Record<Locale, Record<string, string>> = { en, ar };

export function isLocale(value: string | undefined): value is Locale {
  return value === "ar" || value === "en";
}

export function getMessages(locale: Locale): Record<string, string> {
  return dictionaries[locale] ?? en;
}

export function getDictionary(locale: Locale): (key: string) => string {
  const dict = dictionaries[locale] ?? en;
  return (key: string) => dict[key] ?? en[key as keyof typeof en] ?? key;
}

export function dir(locale: Locale): "rtl" | "ltr" {
  return locale === "ar" ? "rtl" : "ltr";
}
