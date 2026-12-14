import en from "../../../i18n/locales/en/common.json";

const messages = en as Record<string, { message: string }>;

export const t = (key: string, vars: Record<string, string | number> = {}): string =>
    (messages[key]?.message ?? key).replace(/\{(\w+)\}/g, (m, name: string) =>
        name in vars ? String(vars[name]) : m,
    );
