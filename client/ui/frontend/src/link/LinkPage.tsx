import { type ReactNode, useCallback, useEffect, useRef, useState } from "react";
import {
    CheckIcon,
    CopyIcon,
    DownloadIcon,
    ExternalLinkIcon,
    FileIcon,
    FolderIcon,
    ImagePlusIcon,
    Loader2Icon,
    LockIcon,
    TypeIcon,
    UnplugIcon,
    XIcon,
} from "lucide-react";
import { Button } from "@/components/buttons/Button";
import { cn } from "@/lib/cn";
import { formatBytes } from "@/lib/formatters";
import { webLink } from "@/lib/weblink";
import NetBirdIcon from "@/assets/logos/netbird.svg";
import {
    cancelOffer,
    createOffer,
    getInfo,
    LinkError,
    type LinkInfo,
    type OfferStatus,
    sendPIN,
    upload,
    watchOffer,
} from "@/link/api";
import { t } from "@/link/strings";

type Tab = "file" | "text";

type Screen =
    | { k: "loading" }
    | { k: "gone" }
    | { k: "pin" }
    | { k: "locked" }
    | { k: "pick"; error?: string }
    | { k: "waiting" }
    | { k: "sending"; sent: number }
    | { k: "done" }
    | { k: "ended"; title: string; body: string }
    | { k: "share" };

type Active = { token: number; id: string; stop: () => void; abort?: () => void };

// Matches the limit the desktop app enforces on text.
const maxTextBytes = 1 << 20;

const textBytes = (s: string) => new TextEncoder().encode(s).length;

const errorText = (err: unknown) => {
    if (err instanceof LinkError && err.message) return err.message;
    if (err instanceof LinkError && err.status === 0) return t("birdDrop.web.offline");
    return t("birdDrop.web.error");
};

export const LinkPage = () => {
    const [info, setInfo] = useState<LinkInfo | null>(null);
    const [screen, setScreen] = useState<Screen>({ k: "loading" });
    const [tab, setTab] = useState<Tab>("file");
    const [file, setFile] = useState<File | null>(null);
    const [text, setText] = useState("");
    const [sentTab, setSentTab] = useState<Tab>("file");
    const active = useRef<Active | null>(null);
    const tokens = useRef(0);

    const load = useCallback(async () => {
        try {
            const i = await getInfo();
            setInfo(i);
            if (!i.authorized) setScreen({ k: i.pinLocked ? "locked" : "pin" });
            else setScreen({ k: i.mode === "share" ? "share" : "pick" });
        } catch {
            setScreen({ k: "gone" });
        }
    }, []);

    useEffect(() => {
        void load();
    }, [load]);

    useEffect(() => {
        if (info?.name) document.title = `Bird Drop · ${info.name}`;
    }, [info?.name]);

    const name = info?.name ?? "";

    const end = useCallback((title: string, body: string) => {
        active.current?.stop();
        active.current = null;
        setScreen({ k: "ended", title, body });
    }, []);

    const startUpload = useCallback(
        (a: Active, body: Blob | string) => {
            if (a.abort) return;
            const up = upload(a.id, body, (sent) => {
                if (active.current?.token === a.token) setScreen({ k: "sending", sent });
            });
            a.abort = up.abort;
            setScreen({ k: "sending", sent: 0 });
            up.done
                .then(() => {
                    if (active.current?.token !== a.token) return;
                    active.current.stop();
                    active.current = null;
                    setScreen({ k: "done" });
                })
                .catch((err: unknown) => {
                    if (active.current?.token !== a.token) return;
                    end(t("birdDrop.web.failedTitle"), errorText(err));
                });
        },
        [end],
    );

    const onStatus = useCallback(
        (a: Active, s: OfferStatus, body: Blob | string) => {
            if (active.current?.token !== a.token) return;
            switch (s.state) {
                case "accepted":
                    startUpload(a, body);
                    return;
                case "done":
                    a.stop();
                    active.current = null;
                    setScreen({ k: "done" });
                    return;
                case "rejected":
                    end(t("birdDrop.web.declinedTitle"), t("birdDrop.web.declinedBody", { name }));
                    return;
                case "canceled":
                    end(t("birdDrop.web.canceledTitle"), s.message ?? "");
                    return;
                case "failed":
                    end(t("birdDrop.web.failedTitle"), s.message || t("birdDrop.web.error"));
                    return;
                default:
                    return;
            }
        },
        [end, name, startUpload],
    );

    const send = async () => {
        if (active.current) return;
        const body: File | string | null = tab === "file" ? file : text;
        if (!body) return;
        const token = ++tokens.current;
        setSentTab(tab);
        setScreen({ k: "waiting" });
        let id: string;
        try {
            id =
                typeof body === "string"
                    ? await createOffer("", textBytes(body), "text")
                    : await createOffer(body.name, body.size, "file");
        } catch (err) {
            if (err instanceof LinkError && err.status === 401) return load();
            setScreen({ k: "pick", error: errorText(err) });
            return;
        }
        if (tokens.current !== token) {
            cancelOffer(id).catch((err: unknown) => console.warn("cancel failed", err));
            return;
        }
        const a: Active = { token, id, stop: () => undefined };
        active.current = a;
        a.stop = watchOffer(
            id,
            (s) => onStatus(a, s, body),
            () => {
                if (active.current?.token === a.token)
                    end(t("birdDrop.web.lostTitle"), t("birdDrop.web.lostBody", { name }));
            },
        );
    };

    const cancel = () => {
        const a = active.current;
        active.current = null;
        tokens.current++;
        setScreen({ k: "pick" });
        if (!a) return;
        a.stop();
        if (a.abort) return a.abort();
        cancelOffer(a.id).catch((err: unknown) => console.warn("cancel failed", err));
    };

    const again = () => {
        setFile(null);
        setText("");
        setScreen({ k: "pick" });
    };

    switch (screen.k) {
        case "loading":
            return (
                <Page>
                    <Loader2Icon
                        size={24}
                        aria-label={t("birdDrop.web.loading")}
                        className={"mx-auto mt-16 animate-spin text-netbird"}
                    />
                </Page>
            );
        case "gone":
            return (
                <Status icon={<UnplugIcon size={24} aria-hidden={"true"} />} tone={"muted"}>
                    <Title sub={t("birdDrop.web.goneBody")}>{t("birdDrop.web.goneTitle")}</Title>
                </Status>
            );
        case "locked":
            return (
                <Status icon={<LockIcon size={24} aria-hidden={"true"} />} tone={"muted"}>
                    <Title sub={t("birdDrop.web.lockedBody", { name })}>
                        {t("birdDrop.web.lockedTitle")}
                    </Title>
                </Status>
            );
        case "pin":
            return <PinScreen info={info} onDone={() => void load()} />;
        case "share":
            return <ShareScreen info={info} onReload={() => void load()} />;
        case "waiting":
            return (
                <Page
                    footer={
                        <BigButton variant={"secondary"} onClick={cancel}>
                            {t("birdDrop.web.cancel")}
                        </BigButton>
                    }
                >
                    <Status inline icon={<Spinner />}>
                        <Title sub={t("birdDrop.web.waitingBody", { name })}>
                            {t("birdDrop.web.waitingTitle", { name })}
                        </Title>
                    </Status>
                    <ItemCard tab={sentTab} file={file} text={text} />
                </Page>
            );
        case "sending": {
            const total = sentTab === "file" ? (file?.size ?? 0) : textBytes(text);
            const pct = total > 0 ? Math.min(100, Math.floor((screen.sent / total) * 100)) : 0;
            return (
                <Page
                    footer={
                        <BigButton variant={"secondary"} onClick={cancel}>
                            {t("birdDrop.web.cancel")}
                        </BigButton>
                    }
                >
                    <Title sub={t("birdDrop.web.sendingBody")}>
                        {t("birdDrop.web.sendingTitle", { name })}
                    </Title>
                    <div
                        className={
                            "mt-6 flex flex-col gap-2 rounded-lg border border-nb-gray-900 bg-nb-gray-940 p-4"
                        }
                    >
                        <div className={"flex items-baseline"}>
                            <span
                                className={
                                    "flex-1 text-3xl font-semibold text-nb-gray-50 tabular-nums"
                                }
                            >
                                {pct}%
                            </span>
                            <span className={"text-xs text-nb-gray-400 tabular-nums"}>
                                {t("birdDrop.web.progress", {
                                    sent: formatBytes(screen.sent, 1),
                                    total: formatBytes(total, 1),
                                })}
                            </span>
                        </div>
                        <div
                            role={"progressbar"}
                            aria-valuenow={pct}
                            aria-valuemin={0}
                            aria-valuemax={100}
                            className={"h-1.5 w-full overflow-hidden rounded-full bg-nb-gray-900"}
                        >
                            <div
                                className={"h-full rounded-full bg-netbird transition-[width]"}
                                style={{ width: `${pct}%` }}
                            />
                        </div>
                    </div>
                    <div className={"mt-5"}>
                        <ItemCard tab={sentTab} file={file} text={text} />
                    </div>
                </Page>
            );
        }
        case "done":
            return (
                <Page footer={<BigButton onClick={again}>{t("birdDrop.web.sendMore")}</BigButton>}>
                    <Status
                        inline
                        tone={"good"}
                        icon={<CheckIcon size={26} aria-hidden={"true"} />}
                    >
                        <Title
                            sub={
                                sentTab === "file"
                                    ? t("birdDrop.web.sentFile", { name })
                                    : t("birdDrop.web.sentText", { name })
                            }
                        >
                            {t("birdDrop.web.sent")}
                        </Title>
                    </Status>
                    <ItemCard tab={sentTab} file={file} text={text} />
                </Page>
            );
        case "ended":
            return (
                <Page
                    footer={
                        <BigButton onClick={() => setScreen({ k: "pick" })}>
                            {t("birdDrop.web.tryAgain")}
                        </BigButton>
                    }
                >
                    <Status inline tone={"muted"} icon={<XIcon size={24} aria-hidden={"true"} />}>
                        <Title sub={screen.body}>{screen.title}</Title>
                    </Status>
                    <ItemCard tab={sentTab} file={file} text={text} />
                </Page>
            );
        case "pick":
            return (
                <PickScreen
                    name={name}
                    tab={tab}
                    file={file}
                    text={text}
                    error={screen.error}
                    onTab={setTab}
                    onFile={setFile}
                    onText={setText}
                    onSend={() => void send()}
                />
            );
    }
};

const PickScreen = ({
    name,
    tab,
    file,
    text,
    error,
    onTab,
    onFile,
    onText,
    onSend,
}: {
    name: string;
    tab: Tab;
    file: File | null;
    text: string;
    error?: string;
    onTab: (t: Tab) => void;
    onFile: (f: File | null) => void;
    onText: (s: string) => void;
    onSend: () => void;
}) => {
    const input = useRef<HTMLInputElement>(null);
    const tooLong = tab === "text" && textBytes(text) > maxTextBytes;
    const ready = tab === "file" ? !!file : text.trim() !== "" && !tooLong;
    const problem = tooLong ? t("birdDrop.web.textTooLong") : error;

    return (
        <Page
            footer={
                <BigButton disabled={!ready} onClick={onSend}>
                    {t("birdDrop.web.send")}
                </BigButton>
            }
        >
            <Title>{t("birdDrop.web.sendTo", { name })}</Title>
            <Tabs tab={tab} onChange={onTab} />
            {tab === "file" ? (
                file ? (
                    <div className={"mt-4"}>
                        <FileCard
                            file={file}
                            trailing={
                                <button
                                    type={"button"}
                                    aria-label={t("birdDrop.web.remove")}
                                    title={t("birdDrop.web.remove")}
                                    onClick={() => onFile(null)}
                                    className={
                                        "cursor-pointer rounded-md p-1.5 text-nb-gray-400 hover:text-nb-gray-100"
                                    }
                                >
                                    <XIcon size={16} aria-hidden={"true"} />
                                </button>
                            }
                        />
                    </div>
                ) : (
                    <button
                        type={"button"}
                        onClick={() => input.current?.click()}
                        className={cn(
                            "mt-4 flex cursor-pointer flex-col items-center justify-center gap-2 rounded-lg px-4 py-8",
                            "border border-dashed border-gray-500/40 bg-nb-gray-900/30",
                        )}
                    >
                        <span
                            className={
                                "flex h-11 w-11 items-center justify-center rounded-full bg-netbird/15 text-netbird"
                            }
                        >
                            <ImagePlusIcon size={20} aria-hidden={"true"} />
                        </span>
                        <span className={"text-base font-medium text-nb-gray-100"}>
                            {t("birdDrop.web.chooseFile")}
                        </span>
                        <span className={"text-xs text-nb-gray-400"}>
                            {t("birdDrop.web.chooseFileHint")}
                        </span>
                    </button>
                )
            ) : (
                <textarea
                    rows={6}
                    value={text}
                    onChange={(e) => onText(e.target.value)}
                    placeholder={t("birdDrop.web.textPlaceholder")}
                    aria-label={t("birdDrop.web.text")}
                    className={cn(
                        "mt-4 w-full resize-none rounded-lg border border-nb-gray-900 bg-nb-gray-940 px-3 py-2.5 text-base",
                        "text-nb-gray-100 outline-hidden placeholder:text-nb-gray-500 focus:border-nb-gray-700",
                    )}
                />
            )}
            <input
                ref={input}
                type={"file"}
                hidden
                onChange={(e) => {
                    onFile(e.target.files?.[0] ?? null);
                    e.target.value = "";
                }}
            />
            {problem && <p className={"mt-3 text-sm text-red-400"}>{problem}</p>}
        </Page>
    );
};

const PinScreen = ({ info, onDone }: { info: LinkInfo | null; onDone: () => void }) => {
    const [pin, setPin] = useState("");
    const [busy, setBusy] = useState(false);
    const [error, setError] = useState("");
    const field = useRef<HTMLInputElement>(null);
    const name = info?.name ?? "";

    useEffect(() => field.current?.focus(), []);

    const submit = async (value: string) => {
        if (busy || value.length !== 4) return;
        setBusy(true);
        setError("");
        try {
            await sendPIN(value);
            onDone();
        } catch (err) {
            if (err instanceof LinkError && (err.status === 423 || err.status === 404)) {
                onDone();
                return;
            }
            setPin("");
            setError(
                err instanceof LinkError && err.status === 403
                    ? t("birdDrop.web.wrongPin")
                    : errorText(err),
            );
        } finally {
            setBusy(false);
        }
    };

    return (
        <Page
            footer={
                <BigButton disabled={pin.length !== 4 || busy} onClick={() => void submit(pin)}>
                    {t("birdDrop.web.continue")}
                </BigButton>
            }
        >
            <Title sub={t("birdDrop.web.pinBody", { name })}>
                {info?.mode === "share"
                    ? t("birdDrop.web.openFrom", { name })
                    : t("birdDrop.web.sendTo", { name })}
            </Title>
            <label className={"relative mt-8 flex justify-center gap-3"}>
                {[0, 1, 2, 3].map((i) => (
                    <span
                        key={i}
                        aria-hidden={"true"}
                        className={cn(
                            "flex h-16 w-14 items-center justify-center rounded-lg border bg-nb-gray-940 font-mono text-2xl font-semibold text-nb-gray-50",
                            i === pin.length
                                ? "border-netbird ring-2 ring-netbird/30"
                                : "border-nb-gray-800",
                        )}
                    >
                        {pin[i] ?? ""}
                    </span>
                ))}
                <input
                    value={pin}
                    onChange={(e) => {
                        const v = e.target.value.replace(/\D/g, "").slice(0, 4);
                        setPin(v);
                        if (v.length === 4) void submit(v);
                    }}
                    inputMode={"numeric"}
                    autoComplete={"one-time-code"}
                    ref={field}
                    aria-label={t("birdDrop.web.pin")}
                    className={"absolute inset-0 h-full w-full cursor-text opacity-0"}
                />
            </label>
            {error && <p className={"mt-4 text-center text-sm text-red-400"}>{error}</p>}
            <p className={"mt-6 text-center text-xs text-nb-gray-400"}>
                {name} · <span className={"font-mono"}>{location.hostname}</span>
            </p>
        </Page>
    );
};

const ShareScreen = ({ info, onReload }: { info: LinkInfo | null; onReload: () => void }) => {
    const name = info?.name ?? "";
    const share = info?.share;
    const text = info?.shareText ?? "";

    if (!share && !text) {
        return (
            <Page
                footer={
                    <BigButton variant={"secondary"} onClick={onReload}>
                        {t("birdDrop.web.checkAgain")}
                    </BigButton>
                }
            >
                <Title sub={t("birdDrop.web.shareBody", { name })}>
                    {t("birdDrop.web.nothingShared", { name })}
                </Title>
            </Page>
        );
    }

    if (!share) {
        return (
            <Page
                footer={
                    <div className={"flex gap-3"}>
                        <CopyButton text={text} variant={webLink(text) ? "secondary" : "primary"} />
                        {webLink(text) && (
                            <a
                                href={webLink(text)}
                                target={"_blank"}
                                rel={"noopener noreferrer"}
                                className={cn(
                                    "flex w-full items-center justify-center gap-2 rounded-md py-3.5 text-base font-medium",
                                    "bg-netbird text-white transition-colors hover:bg-netbird-500",
                                )}
                            >
                                <ExternalLinkIcon size={18} aria-hidden={"true"} />
                                {t("birdDrop.web.open")}
                            </a>
                        )}
                    </div>
                }
            >
                <Title sub={t("birdDrop.web.shareBody", { name })}>
                    {t("birdDrop.web.sharedText", { name })}
                </Title>
                <p
                    className={
                        "mt-6 max-h-[50vh] overflow-y-auto rounded-lg border border-nb-gray-900 bg-nb-gray-940 p-4 font-mono text-sm wrap-break-word whitespace-pre-wrap text-nb-gray-100 select-text"
                    }
                >
                    {text}
                </p>
            </Page>
        );
    }

    const folder = share.kind === "folder";
    const meta = folder
        ? `${t("birdDrop.row.files", { count: share.files ?? 0 })} · ${formatBytes(share.size, 1)}`
        : formatBytes(share.size, 1);
    return (
        <Page
            footer={
                <a
                    href={"api/share"}
                    download={folder ? `${share.name}.zip` : share.name}
                    className={cn(
                        "flex w-full items-center justify-center gap-2 rounded-md py-3.5 text-base font-medium",
                        "bg-netbird text-white transition-colors hover:bg-netbird-500",
                    )}
                >
                    <DownloadIcon size={18} aria-hidden={"true"} />
                    {t("birdDrop.web.download")}
                </a>
            }
        >
            <Title sub={t("birdDrop.web.shareBody", { name })}>
                {folder
                    ? t("birdDrop.web.sharedFolder", { name })
                    : t("birdDrop.web.sharedFile", { name })}
            </Title>
            <div
                className={
                    "mt-6 flex items-center gap-3 rounded-lg border border-nb-gray-900 bg-nb-gray-940 p-4"
                }
            >
                <span
                    className={
                        "flex h-12 w-12 shrink-0 items-center justify-center rounded-md bg-netbird/15 text-netbird"
                    }
                >
                    {folder ? (
                        <FolderIcon size={22} aria-hidden={"true"} />
                    ) : (
                        <FileIcon size={22} aria-hidden={"true"} />
                    )}
                </span>
                <span className={"flex min-w-0 flex-1 flex-col leading-tight"}>
                    <span className={"truncate text-base font-medium text-nb-gray-100"}>
                        {share.name}
                    </span>
                    <span className={"text-sm text-nb-gray-400"}>{meta}</span>
                </span>
            </div>
            {folder && (
                <p className={"mt-3 text-xs text-nb-gray-400"}>{t("birdDrop.web.zipNote")}</p>
            )}
        </Page>
    );
};

const copyText = async (text: string) => {
    // Plain http pages have no clipboard API, so fall back to a hidden text field.
    if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(text);
        return;
    }
    const area = document.createElement("textarea");
    area.value = text;
    area.setAttribute("readonly", "");
    area.style.position = "fixed";
    area.style.opacity = "0";
    document.body.appendChild(area);
    area.select();
    const ok = document.execCommand("copy");
    area.remove();
    if (!ok) throw new Error("copy refused");
};

const CopyButton = ({ text, variant }: { text: string; variant?: "primary" | "secondary" }) => {
    const [copied, setCopied] = useState(false);
    useEffect(() => {
        if (!copied) return;
        const id = setTimeout(() => setCopied(false), 1500);
        return () => clearTimeout(id);
    }, [copied]);
    return (
        <BigButton
            variant={variant}
            onClick={() =>
                copyText(text)
                    .then(() => setCopied(true))
                    .catch((err: unknown) => console.warn("copy failed", err))
            }
        >
            {copied ? (
                <CheckIcon size={18} aria-hidden={"true"} />
            ) : (
                <CopyIcon size={18} aria-hidden={"true"} />
            )}
            {copied ? t("birdDrop.web.copied") : t("birdDrop.web.copy")}
        </BigButton>
    );
};

const Page = ({ children, footer }: { children: ReactNode; footer?: ReactNode }) => (
    <div className={"flex h-full flex-col overflow-y-auto bg-nb-gray text-nb-gray-200"}>
        <div className={"mx-auto flex w-full max-w-md flex-1 flex-col"}>
            <header className={"flex items-center gap-2 px-5 pt-5 pb-2"}>
                <img src={NetBirdIcon} alt={""} className={"h-4"} />
                <span className={"text-sm font-medium text-nb-gray-100"}>Bird Drop</span>
            </header>
            <main className={"flex flex-1 flex-col px-5 pt-6"}>{children}</main>
            {footer && <div className={"px-5 pt-3 pb-8"}>{footer}</div>}
        </div>
    </div>
);

const Title = ({ children, sub }: { children: ReactNode; sub?: ReactNode }) => (
    <div className={"flex flex-col gap-1.5"}>
        <h1 className={"text-2xl font-semibold wrap-break-word text-nb-gray-50"}>{children}</h1>
        {sub && <p className={"text-sm leading-snug text-nb-gray-400"}>{sub}</p>}
    </div>
);

const Status = ({
    icon,
    tone = "brand",
    inline,
    children,
}: {
    icon: ReactNode;
    tone?: "brand" | "good" | "muted";
    inline?: boolean;
    children: ReactNode;
}) => {
    const body = (
        <div className={"flex flex-col items-center gap-4 pt-6 pb-8 text-center"}>
            <span
                className={cn(
                    "flex h-14 w-14 items-center justify-center rounded-full",
                    tone === "good" && "bg-green-500/15 text-green-400",
                    tone === "muted" && "bg-nb-gray-920 text-nb-gray-300",
                    tone === "brand" && "bg-nb-gray-920 text-netbird",
                )}
            >
                {icon}
            </span>
            {children}
        </div>
    );
    return inline ? body : <Page>{body}</Page>;
};

const Spinner = () => <Loader2Icon size={24} aria-hidden={"true"} className={"animate-spin"} />;

const BigButton = ({
    children,
    variant = "primary",
    disabled,
    onClick,
}: {
    children: ReactNode;
    variant?: "primary" | "secondary";
    disabled?: boolean;
    onClick?: () => void;
}) => (
    <Button
        variant={variant}
        disabled={disabled}
        onClick={onClick}
        className={"w-full py-3.5 text-base font-medium"}
    >
        {children}
    </Button>
);

const Tabs = ({ tab, onChange }: { tab: Tab; onChange: (t: Tab) => void }) => (
    <div
        role={"tablist"}
        className={"mt-5 grid grid-cols-2 gap-1 rounded-md bg-nb-gray-900/60 p-1"}
    >
        {[
            { k: "file" as const, label: t("birdDrop.web.file"), Icon: FileIcon },
            { k: "text" as const, label: t("birdDrop.web.text"), Icon: TypeIcon },
        ].map(({ k, label, Icon }) => (
            <button
                key={k}
                type={"button"}
                role={"tab"}
                aria-selected={tab === k}
                onClick={() => onChange(k)}
                className={cn(
                    "flex cursor-pointer items-center justify-center gap-1.5 rounded px-2 py-2 text-sm font-medium",
                    tab === k ? "bg-nb-gray-800 text-nb-gray-50 shadow-xs" : "text-nb-gray-400",
                )}
            >
                <Icon size={15} aria-hidden={"true"} />
                {label}
            </button>
        ))}
    </div>
);

const ItemCard = ({ tab, file, text }: { tab: Tab; file: File | null; text: string }) => {
    if (tab === "file") return file ? <FileCard file={file} /> : null;
    return (
        <p
            className={
                "line-clamp-4 rounded-lg border border-nb-gray-900 bg-nb-gray-940 px-3 py-2.5 text-sm wrap-break-word whitespace-pre-wrap text-nb-gray-100"
            }
        >
            {text}
        </p>
    );
};

const FileCard = ({ file, trailing }: { file: File; trailing?: ReactNode }) => (
    <div
        className={
            "flex items-center gap-3 rounded-lg border border-nb-gray-900 bg-nb-gray-940 px-3 py-2.5"
        }
    >
        <Thumb file={file} />
        <span className={"flex min-w-0 flex-1 flex-col leading-tight"}>
            <span className={"truncate text-sm font-medium text-nb-gray-100"}>{file.name}</span>
            <span className={"text-xs text-nb-gray-400"}>{formatBytes(file.size, 1)}</span>
        </span>
        {trailing}
    </div>
);

const Thumb = ({ file }: { file: File }) => {
    const [src, setSrc] = useState("");
    useEffect(() => {
        if (!file.type.startsWith("image/")) return;
        const url = URL.createObjectURL(file);
        setSrc(url);
        return () => URL.revokeObjectURL(url);
    }, [file]);
    return (
        <span
            aria-hidden={"true"}
            className={
                "flex h-11 w-11 shrink-0 items-center justify-center overflow-hidden rounded-md bg-nb-gray-900 text-nb-gray-300"
            }
        >
            {src ? (
                <img
                    src={src}
                    alt={""}
                    onError={() => setSrc("")}
                    className={"h-full w-full object-cover"}
                />
            ) : (
                <FileIcon size={18} />
            )}
        </span>
    );
};
