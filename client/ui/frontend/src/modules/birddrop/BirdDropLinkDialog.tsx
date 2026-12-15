import { useCallback, useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { Events } from "@wailsio/runtime";
import QRCode from "qrcode";
import {
    CheckIcon,
    CopyIcon,
    DownloadIcon,
    InboxIcon,
    QrCodeIcon,
    RefreshCwIcon,
    UploadIcon,
} from "lucide-react";
import { BirdDrop, BirdDropLink } from "@bindings/services";
import {
    BirdDropKind,
    type BirdDropClipboard,
    type BirdDropLinkState,
    type BirdDropPath,
} from "@bindings/services/models.js";
import * as Dialog from "@/components/dialog/Dialog";
import { Button } from "@/components/buttons/Button";
import { DialogDescription } from "@/components/dialog/DialogDescription";
import { DialogHeading } from "@/components/dialog/DialogHeading";
import { ToggleSwitch } from "@/components/switches/ToggleSwitch";
import { cn } from "@/lib/cn";
import { errorDialogFor } from "@/lib/errors";
import {
    EVENT_BIRDDROP_DROPPED,
    saveFolder,
    useBirdDropLink,
} from "@/modules/birddrop/birddropUtils";
import {
    ClipboardContent,
    DropZone,
    KindTabs,
    PickedItem,
    type PathKind,
} from "@/modules/birddrop/BirdDropSendDialog";

type Mode = "receive" | "share";

export const BirdDropLinkDialog = ({ onClose }: { onClose: () => void }) => {
    const { t } = useTranslation();
    const link = useBirdDropLink();
    const [mode, setMode] = useState<Mode>("receive");
    const [kind, setKind] = useState<BirdDropKind>(BirdDropKind.BirdDropKindFile);
    const [clip, setClip] = useState<BirdDropClipboard | null>(null);
    const [pasted, setPasted] = useState<{ path: string; skipped: number } | null>(null);
    const [failed, setFailed] = useState(false);
    const [wasRunning, setWasRunning] = useState(false);
    const [showQr, setShowQr] = useState(true);
    const queue = useRef<Promise<unknown>>(Promise.resolve());
    const enqueue = useCallback(<T,>(fn: () => Promise<T>): Promise<T> => {
        const next = queue.current.then(fn);
        queue.current = next.catch(() => undefined);
        return next;
    }, []);

    const run = useCallback(
        <T,>(fn: () => Promise<T>, title: string) =>
            enqueue(fn).catch((err: unknown) => errorDialogFor(t(title), err)),
        [enqueue, t],
    );

    const start = useCallback(
        (m: Mode) => {
            setFailed(false);
            setWasRunning(false);
            enqueue(async () =>
                m === "receive"
                    ? BirdDropLink.Start(await saveFolder())
                    : BirdDropLink.StartShare(),
            ).catch((err: unknown) => {
                setFailed(true);
                errorDialogFor(t("birdDrop.error.linkTitle"), err).catch(console.error);
            });
        },
        [enqueue, t],
    );

    useEffect(() => {
        start(mode);
    }, [mode, start]);

    useEffect(() => {
        if (link.running) setWasRunning(true);
    }, [link.running]);

    useEffect(
        () => () => {
            enqueue(() => BirdDropLink.Stop()).catch((err: unknown) =>
                console.warn("[BirdDrop] stop link", err),
            );
        },
        [enqueue],
    );

    const share = useCallback(
        (path: string) => run(() => BirdDropLink.Share(path), "birdDrop.error.readTitle"),
        [run],
    );

    const shareClipboard = useCallback(
        async (read?: BirdDropClipboard, publish = false) => {
            const c = read ?? (await BirdDrop.ReadClipboard());
            setClip(c);
            await run(
                () =>
                    publish && c.text && !c.paths?.length
                        ? BirdDropLink.ShareText(c.text)
                        : BirdDropLink.ClearShare(),
                "birdDrop.error.readTitle",
            );
        },
        [run],
    );

    const sharePaths = useCallback(
        (paths: BirdDropPath[], wasPasted: boolean) => {
            setKind(paths[0].kind);
            setPasted(wasPasted ? { path: paths[0].path, skipped: paths.length - 1 } : null);
            void share(paths[0].path);
        },
        [share],
    );

    useEffect(() => {
        if (mode !== "share" || !link.running) return;
        const onKey = (e: KeyboardEvent) => {
            if (!(e.ctrlKey || e.metaKey) || e.key.toLowerCase() !== "v") return;
            if (e.target instanceof HTMLInputElement || e.target instanceof HTMLTextAreaElement)
                return;
            e.preventDefault();
            BirdDrop.ReadClipboard()
                .then((c) => {
                    if (c.paths?.length) return sharePaths(c.paths, true);
                    setKind(BirdDropKind.BirdDropKindClipboard);
                    return shareClipboard(c, true);
                })
                .catch((err: unknown) => console.warn("[BirdDrop] paste failed", err));
        };
        globalThis.addEventListener("keydown", onKey);
        return () => globalThis.removeEventListener("keydown", onKey);
    }, [mode, link.running, sharePaths, shareClipboard]);

    useEffect(
        () =>
            Events.On(EVENT_BIRDDROP_DROPPED, (e: { data: string[] }) => {
                const files = e.data ?? [];
                if (mode !== "share" || files.length === 0) return;
                BirdDrop.Describe(files[0])
                    .then((p) => sharePaths([p], false))
                    .catch((err: unknown) =>
                        errorDialogFor(t("birdDrop.error.readTitle"), err).catch(console.error),
                    );
            }),
        [mode, sharePaths, t],
    );

    const changeKind = (k: BirdDropKind) => {
        setKind(k);
        setPasted(null);
        void run(() => BirdDropLink.ClearShare(), "birdDrop.error.readTitle");
        if (k === BirdDropKind.BirdDropKindClipboard) {
            shareClipboard().catch((err: unknown) =>
                console.warn("[BirdDrop] read clipboard", err),
            );
        }
    };

    const browse = async (k: PathKind) => {
        const title =
            k === BirdDropKind.BirdDropKindFolder
                ? t("birdDrop.send.chooseFolder")
                : t("birdDrop.send.chooseFile");
        try {
            const p =
                k === BirdDropKind.BirdDropKindFolder
                    ? await BirdDrop.ChooseFolder(title)
                    : await BirdDrop.ChooseFile(title);
            if (p.path) sharePaths([p], false);
        } catch (err) {
            await errorDialogFor(t("birdDrop.error.readTitle"), err);
        }
    };

    const hasShare = !!link.share || !!link.shareText;
    const live = link.running && (mode === "receive" || hasShare);
    const stopped = !link.running && (failed || wasRunning);

    return (
        <Dialog.Root open onOpenChange={(open) => !open && onClose()}>
            <Dialog.Content
                maxWidthClass={"max-w-md"}
                className={"min-w-0 py-5"}
                srTitle={t("birdDrop.link.title")}
                onOpenAutoFocus={(e) => e.preventDefault()}
                data-file-drop-target={""}
            >
                <div className={"flex flex-col gap-4 px-5"}>
                    <div className={"flex flex-col gap-1 ps-1 pe-8"}>
                        <DialogHeading align={"start"}>{t("birdDrop.link.title")}</DialogHeading>
                        <DialogDescription align={"start"}>
                            {mode === "receive"
                                ? t("birdDrop.link.receiveBody")
                                : t("birdDrop.link.shareBody")}
                        </DialogDescription>
                    </div>
                    <ModeTabs
                        mode={mode}
                        onChange={(m) => {
                            setKind(BirdDropKind.BirdDropKindFile);
                            setClip(null);
                            setMode(m);
                        }}
                    />
                    {mode === "share" && link.running && (
                        <>
                            <KindTabs kind={kind} onChange={changeKind} />
                            <ShareContent
                                link={link}
                                kind={kind}
                                clip={clip}
                                onBrowse={(k) => void browse(k)}
                                onClear={() =>
                                    void run(
                                        () => BirdDropLink.ClearShare(),
                                        "birdDrop.error.readTitle",
                                    )
                                }
                                onRefresh={() =>
                                    shareClipboard().catch((err: unknown) =>
                                        console.warn("[BirdDrop] read clipboard", err),
                                    )
                                }
                                pasted={pasted}
                                onShareText={() =>
                                    void run(
                                        () => BirdDropLink.ShareText(clip?.text ?? ""),
                                        "birdDrop.error.readTitle",
                                    )
                                }
                                onUsePaths={(paths) => sharePaths(paths, true)}
                            />
                        </>
                    )}
                    {live && (
                        <LinkBox
                            link={link}
                            mode={mode}
                            showQr={showQr}
                            onToggleQr={() => setShowQr((v) => !v)}
                            onRequirePIN={(on) =>
                                void run(
                                    () => BirdDropLink.SetRequirePIN(on),
                                    "birdDrop.error.linkTitle",
                                )
                            }
                            onNewPIN={() =>
                                void run(() => BirdDropLink.NewPIN(), "birdDrop.error.linkTitle")
                            }
                            onAutoAccept={(on) =>
                                void run(
                                    async () => BirdDropLink.SetAutoAccept(on, await saveFolder()),
                                    "birdDrop.error.linkTitle",
                                )
                            }
                        />
                    )}
                    {stopped && (
                        <div className={"flex items-center gap-4 pt-1"}>
                            <p
                                className={
                                    "min-w-0 flex-1 ps-1 text-xs leading-snug text-nb-gray-400"
                                }
                            >
                                {t("birdDrop.link.stopped")}
                            </p>
                            <Button variant={"secondary"} size={"sm"} onClick={() => start(mode)}>
                                {t("birdDrop.link.restart")}
                            </Button>
                        </div>
                    )}
                    {live && (
                        <div className={"flex items-center gap-4 pt-1"}>
                            <p
                                className={
                                    "min-w-0 flex-1 ps-1 text-xs leading-snug text-nb-gray-400"
                                }
                            >
                                {t("birdDrop.link.stopNote")}
                            </p>
                            <Button variant={"secondary"} size={"sm"} onClick={onClose}>
                                {t("birdDrop.link.stop")}
                            </Button>
                        </div>
                    )}
                </div>
            </Dialog.Content>
        </Dialog.Root>
    );
};

const ShareContent = ({
    link,
    kind,
    clip,
    pasted,
    onBrowse,
    onClear,
    onRefresh,
    onShareText,
    onUsePaths,
}: {
    link: BirdDropLinkState;
    kind: BirdDropKind;
    clip: BirdDropClipboard | null;
    pasted: { path: string; skipped: number } | null;
    onBrowse: (k: PathKind) => void;
    onClear: () => void;
    onRefresh: () => void;
    onShareText: () => void;
    onUsePaths: (paths: BirdDropPath[]) => void;
}) => {
    const { t } = useTranslation();
    if (link.share) {
        const p = pasted?.path === link.share.path ? pasted : null;
        return (
            <>
                <PickedItem
                    picked={{ path: link.share, pasted: !!p, skipped: p?.skipped ?? 0 }}
                    onClear={onClear}
                />
                {!!p?.skipped && (
                    <p className={"-mt-2 ps-1 text-xs leading-snug text-nb-gray-400"}>
                        {t("birdDrop.send.skipped", {
                            count: p.skipped + 1,
                            name: link.share.name,
                        })}
                    </p>
                )}
            </>
        );
    }
    if (kind === BirdDropKind.BirdDropKindClipboard) {
        const unshared = !!clip?.text && !clip.paths?.length && !link.shareText;
        return (
            <>
                <ClipboardContent clip={clip} onRefresh={onRefresh} onUsePaths={onUsePaths} />
                {unshared && (
                    <Button
                        variant={"secondary"}
                        size={"xs"}
                        className={"-mt-2 self-end"}
                        onClick={onShareText}
                    >
                        {t("birdDrop.link.shareText")}
                    </Button>
                )}
            </>
        );
    }
    return <DropZone kind={kind as PathKind} onBrowse={onBrowse} />;
};

const LinkBox = ({
    link,
    mode,
    showQr,
    onToggleQr,
    onRequirePIN,
    onNewPIN,
    onAutoAccept,
}: {
    link: BirdDropLinkState;
    mode: Mode;
    showQr: boolean;
    onToggleQr: () => void;
    onRequirePIN: (on: boolean) => void;
    onNewPIN: () => void;
    onAutoAccept: (on: boolean) => void;
}) => {
    const { t } = useTranslation();
    const [copied, setCopied] = useState(false);
    const qr = useQRCode(link.url);

    useEffect(() => {
        if (!copied) return;
        const id = setTimeout(() => setCopied(false), 1500);
        return () => clearTimeout(id);
    }, [copied]);

    const copy = () => {
        BirdDrop.CopyText(link.url)
            .then(() => setCopied(true))
            .catch((err: unknown) => console.warn("[BirdDrop] copy link", err));
    };

    return (
        <div className={"overflow-hidden rounded-md border border-nb-gray-900"}>
            <div className={"flex items-center gap-1 py-1 ps-3 pe-1"}>
                <span
                    className={
                        "min-w-0 flex-1 truncate font-mono text-[0.8rem] text-nb-gray-100 select-all"
                    }
                    title={link.url}
                >
                    {link.url}
                </span>
                <LinkIconButton
                    icon={copied ? CheckIcon : CopyIcon}
                    label={t("birdDrop.link.copy")}
                    onClick={copy}
                />
                <LinkIconButton
                    icon={QrCodeIcon}
                    label={t("birdDrop.link.qr")}
                    active={showQr}
                    onClick={onToggleQr}
                />
            </div>
            <div
                className={cn("flex gap-4 border-t border-nb-gray-900 p-3", !showQr && "flex-col")}
            >
                {showQr && qr && (
                    <img
                        src={qr}
                        alt={t("birdDrop.link.qr")}
                        className={"h-29 w-29 shrink-0 rounded-md bg-white p-2"}
                    />
                )}
                <div className={"flex min-w-0 flex-1 flex-col justify-center gap-3"}>
                    <Setting
                        label={t("birdDrop.link.requirePin")}
                        checked={link.requirePin}
                        onChange={onRequirePIN}
                    >
                        {link.requirePin && (
                            <PinChip pin={link.pin} locked={link.pinLocked} onNew={onNewPIN} />
                        )}
                    </Setting>
                    {mode === "receive" ? (
                        <Setting
                            label={t("birdDrop.link.autoAccept")}
                            checked={link.autoAccept}
                            onChange={onAutoAccept}
                        />
                    ) : (
                        <div className={"flex items-center gap-2 text-xs text-nb-gray-400"}>
                            <DownloadIcon size={13} aria-hidden={"true"} />
                            {t("birdDrop.link.downloads", { count: link.downloads })}
                        </div>
                    )}
                </div>
            </div>
        </div>
    );
};

const useQRCode = (url: string) => {
    const [src, setSrc] = useState("");
    useEffect(() => {
        if (!url) {
            setSrc("");
            return;
        }
        let cancelled = false;
        QRCode.toDataURL(url, { margin: 0, width: 200, errorCorrectionLevel: "M" })
            .then((d) => !cancelled && setSrc(d))
            .catch((err: unknown) => console.warn("[BirdDrop] QR code", err));
        return () => {
            cancelled = true;
        };
    }, [url]);
    return src;
};

const ModeTabs = ({ mode, onChange }: { mode: Mode; onChange: (m: Mode) => void }) => {
    const { t } = useTranslation();
    const options = [
        { m: "receive" as const, label: t("birdDrop.link.receive"), Icon: InboxIcon },
        { m: "share" as const, label: t("birdDrop.link.share"), Icon: UploadIcon },
    ];
    return (
        <div role={"tablist"} className={"grid grid-cols-2 gap-1 rounded-md bg-nb-gray-900/60 p-1"}>
            {options.map(({ m, label, Icon }) => {
                const on = m === mode;
                return (
                    <button
                        key={m}
                        type={"button"}
                        role={"tab"}
                        aria-selected={on}
                        onClick={() => !on && onChange(m)}
                        className={cn(
                            "flex cursor-pointer items-center justify-center gap-1.5 rounded px-2 py-1.5 text-xs font-medium",
                            "outline-hidden transition-colors focus-visible:ring-2 focus-visible:ring-netbird/60",
                            on
                                ? "bg-nb-gray-800 text-nb-gray-50 shadow-xs"
                                : "text-nb-gray-400 hover:text-nb-gray-200",
                        )}
                    >
                        <Icon size={13} aria-hidden={"true"} />
                        {label}
                    </button>
                );
            })}
        </div>
    );
};

const Setting = ({
    label,
    checked,
    onChange,
    children,
}: {
    label: string;
    checked: boolean;
    onChange: (v: boolean) => void;
    children?: React.ReactNode;
}) => (
    <div className={"flex flex-col gap-2"}>
        <label className={"flex cursor-pointer items-center gap-3"}>
            <span className={"min-w-0 flex-1 text-[0.81rem] font-medium text-nb-gray-100"}>
                {label}
            </span>
            <ToggleSwitch size={"small"} checked={checked} onCheckedChange={onChange} />
        </label>
        {children}
    </div>
);

const PinChip = ({ pin, locked, onNew }: { pin: string; locked: boolean; onNew: () => void }) => {
    const { t } = useTranslation();
    return (
        <div className={"flex flex-col gap-1.5"}>
            <div className={cn("flex items-center gap-1.5", locked && "opacity-50")}>
                {[...pin].map((d, i) => (
                    <span
                        key={i}
                        className={
                            "flex h-8 w-7 items-center justify-center rounded-md border border-nb-gray-800 bg-nb-gray-920 font-mono text-sm font-semibold text-nb-gray-50"
                        }
                    >
                        {d}
                    </span>
                ))}
                <button
                    type={"button"}
                    aria-label={t("birdDrop.link.newPin")}
                    title={t("birdDrop.link.newPin")}
                    onClick={onNew}
                    className={
                        "ms-1 cursor-pointer rounded-md p-1.5 text-nb-gray-400 transition-colors hover:text-nb-gray-100"
                    }
                >
                    <RefreshCwIcon size={13} aria-hidden={"true"} />
                </button>
            </div>
            {locked && (
                <p className={"text-xs leading-snug text-red-400"}>
                    {t("birdDrop.link.pinLocked")}
                </p>
            )}
        </div>
    );
};

const LinkIconButton = ({
    icon: Icon,
    label,
    active,
    onClick,
}: {
    icon: typeof CopyIcon;
    label: string;
    active?: boolean;
    onClick: () => void;
}) => (
    <button
        type={"button"}
        aria-label={label}
        title={label}
        aria-pressed={active}
        onClick={onClick}
        className={cn(
            "flex h-8 w-8 shrink-0 cursor-pointer items-center justify-center rounded-md transition-colors",
            active
                ? "bg-nb-gray-900 text-nb-gray-100"
                : "text-nb-gray-400 hover:bg-nb-gray-910 hover:text-nb-gray-100",
        )}
    >
        <Icon size={14} aria-hidden={"true"} />
    </button>
);
