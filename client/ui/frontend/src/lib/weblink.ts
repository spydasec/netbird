export const webLink = (text: string): string => {
    const s = text.trim();
    if (s === "" || /\s/.test(s)) return "";
    try {
        const u = new URL(s);
        return u.protocol === "http:" || u.protocol === "https:" ? u.href : "";
    } catch {
        return "";
    }
};
