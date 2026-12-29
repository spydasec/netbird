import { type RefObject, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { Events } from "@wailsio/runtime";
import { CheckIcon, RefreshCwIcon, UploadIcon, XIcon } from "lucide-react";
import { BirdDrop } from "@bindings/services";
import {
    BirdDropKind,
    type BirdDropClipboard,
    type BirdDropPath,
} from "@bindings/services/models.js";
import * as Dialog from "@/components/dialog/Dialog";
import { Button } from "@/components/buttons/Button";
import { DialogActions } from "@/components/dialog/DialogActions";
import { DialogDescription } from "@/components/dialog/DialogDescription";
import { DialogHeading } from "@/components/dialog/DialogHeading";
import { SearchInput } from "@/components/inputs/SearchInput";
import { useStatus } from "@/contexts/StatusContext";
import { cn } from "@/lib/cn";
import { errorDialogFor } from "@/lib/errors";
import { formatBytes, shortenDns } from "@/lib/formatters";
import { EVENT_BIRDDROP_DROPPED, kindIcon } from "@/modules/birddrop/birddropUtils";

export type PathKind = BirdDropKind.BirdDropKindFile | BirdDropKind.BirdDropKindFolder;
export type Picked = { path: BirdDropPath; pasted: boolean; skipped: number };

export const BirdDropSendDialog = ({
    onClose,
    onSent,
}: {
    onClose: () => void;
    onSent: () => void;
}) => {
    const { t } = useTranslation();
    const [peer, setPeer] = useState<string | null>(null);
    const [kind, setKind] = useState<BirdDropKind>(BirdDropKind.BirdDropKindFile);
    const [picked, setPicked] = useState<Picked | null>(null);
    const [clip, setClip] = useState<BirdDropClipboard | null>(null);
    const [busy, setBusy] = useState(false);
    const searchRef = useRef<HTMLInputElement>(null);

    const readClipboard = useCallback(async () => {
        const c = await BirdDrop.ReadClipboard();
        setClip(c);
        return c;
    }, []);

    const pick = useCallback((first: BirdDropPath, count: number, pasted: boolean) => {
        setKind(first.kind);
        setPicked({ path: first, pasted, skipped: count - 1 });
    }, []);

    const changeKind = (k: BirdDropKind) => {
        setKind(k);
        setPicked(null);
        if (k === BirdDropKind.BirdDropKindClipboard) {
            readClipboard().catch((err: unknown) => console.warn("[BirdDrop] read clipboard", err));
        }
    };

    // Ctrl+V or Cmd+V anywhere in the dialog except a text field. The peer
    // search has focus on open, so it counts as outside until typed in.
    useEffect(() => {
        const onKey = (e: KeyboardEvent) => {
            if (!(e.ctrlKey || e.metaKey) || e.key.toLowerCase() !== "v") return;
            const target = e.target;
            const emptySearch = target === searchRef.current && searchRef.current?.value === "";
            if (
                !emptySearch &&
                (target instanceof HTMLInputElement || target instanceof HTMLTextAreaElement)
            )
                return;
            e.preventDefault();
            readClipboard()
                .then((c) => {
                    if (c.paths?.length) return pick(c.paths[0], c.paths.length, true);
                    setKind(BirdDropKind.BirdDropKindClipboard);
                    setPicked(null);
                })
                .catch((err: unknown) => console.warn("[BirdDrop] paste failed", err));
        };
        globalThis.addEventListener("keydown", onKey);
        return () => globalThis.removeEventListener("keydown", onKey);
    }, [readClipboard, pick]);

    useEffect(
        () =>
            Events.On(EVENT_BIRDDROP_DROPPED, (e: { data: string[] }) => {
                const files = e.data ?? [];
                if (files.length === 0) return;
                BirdDrop.Describe(files[0])
                    .then((p) => pick(p, files.length, false))
                    .catch((err: unknown) =>
                        errorDialogFor(t("birdDrop.error.readTitle"), err).catch(console.error),
                    );
            }),
        [t, pick],
    );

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
            if (p.path) setPicked({ path: p, pasted: false, skipped: 0 });
        } catch (err) {
            await errorDialogFor(t("birdDrop.error.readTitle"), err);
        }
    };

    const clipboardText =
        kind === BirdDropKind.BirdDropKindClipboard && !clip?.paths?.length
            ? (clip?.text ?? "")
            : "";
    const ready =
        !!peer && (kind === BirdDropKind.BirdDropKindClipboard ? clipboardText !== "" : !!picked);

    const send = async () => {
        if (!peer || busy) return;
        setBusy(true);
        try {
            if (kind === BirdDropKind.BirdDropKindClipboard) {
                await BirdDrop.SendText(peer, clipboardText);
            } else if (picked) {
                await BirdDrop.Send(peer, picked.path.path);
            }
            onSent();
        } catch (err) {
            await errorDialogFor(t("birdDrop.error.sendTitle"), err);
        } finally {
            setBusy(false);
        }
    };

    return (
        <Dialog.Root open onOpenChange={(open) => !open && onClose()}>
            <Dialog.Content
                maxWidthClass={"max-w-md"}
                className={"min-w-0 py-5"}
                srTitle={t("birdDrop.send.title")}
                onOpenAutoFocus={(e) => {
                    e.preventDefault();
                    searchRef.current?.focus();
                }}
                data-file-drop-target={""}
            >
                <div className={"flex flex-col gap-4 px-5"}>
                    <div className={"flex flex-col gap-1 ps-1"}>
                        <DialogHeading align={"start"}>{t("birdDrop.send.title")}</DialogHeading>
                        <DialogDescription align={"start"}>
                            {t("birdDrop.send.description")}
                        </DialogDescription>
                    </div>
                    <PeerList selected={peer} onSelect={setPeer} searchRef={searchRef} />
                    <KindTabs kind={kind} onChange={changeKind} />
                    {kind === BirdDropKind.BirdDropKindClipboard ? (
                        <ClipboardContent
                            clip={clip}
                            onRefresh={() =>
                                readClipboard().catch((err: unknown) =>
                                    console.warn("[BirdDrop] read clipboard", err),
                                )
                            }
                            onUsePaths={(paths) => pick(paths[0], paths.length, true)}
                        />
                    ) : picked ? (
                        <>
                            <PickedItem picked={picked} onClear={() => setPicked(null)} />
                            {picked.skipped > 0 && (
                                <p className={"-mt-2 ps-1 text-xs leading-snug text-nb-gray-400"}>
                                    {t("birdDrop.send.skipped", {
                                        count: picked.skipped + 1,
                                        name: picked.path.name,
                                    })}
                                </p>
                            )}
                        </>
                    ) : (
                        <DropZone kind={kind as PathKind} onBrowse={browse} />
                    )}
                    <DialogActions className={"flex-row justify-end gap-2.5"}>
                        <Button variant={"secondary"} size={"sm"} onClick={onClose}>
                            {t("birdDrop.action.cancel")}
                        </Button>
                        <Button
                            variant={"primary"}
                            size={"sm"}
                            disabled={!ready || busy}
                            onClick={() => void send()}
                        >
                            {t("birdDrop.action.send")}
                        </Button>
                    </DialogActions>
                </div>
            </Dialog.Content>
        </Dialog.Root>
    );
};

export const KindTabs = ({
    kind,
    onChange,
}: {
    kind: BirdDropKind;
    onChange: (k: BirdDropKind) => void;
}) => {
    const { t } = useTranslation();
    const options = [
        { k: BirdDropKind.BirdDropKindFile, label: t("birdDrop.kind.file") },
        { k: BirdDropKind.BirdDropKindFolder, label: t("birdDrop.kind.folder") },
        { k: BirdDropKind.BirdDropKindClipboard, label: t("birdDrop.kind.clipboard") },
    ];
    return (
        <div role={"tablist"} className={"grid grid-cols-3 gap-1 rounded-md bg-nb-gray-900/60 p-1"}>
            {options.map((o) => {
                const Icon = kindIcon(o.k);
                const on = o.k === kind;
                return (
                    <button
                        key={o.k}
                        type={"button"}
                        role={"tab"}
                        aria-selected={on}
                        onClick={() => onChange(o.k)}
                        className={cn(
                            "flex cursor-pointer items-center justify-center gap-1.5 rounded px-2 py-1.5 text-xs font-medium",
                            "outline-hidden transition-colors focus-visible:ring-2 focus-visible:ring-netbird/60",
                            on
                                ? "bg-nb-gray-800 text-nb-gray-50 shadow-xs"
                                : "text-nb-gray-400 hover:text-nb-gray-200",
                        )}
                    >
                        <Icon size={13} aria-hidden={"true"} />
                        {o.label}
                    </button>
                );
            })}
        </div>
    );
};

const PeerList = ({
    selected,
    onSelect,
    searchRef,
}: {
    selected: string | null;
    onSelect: (fqdn: string) => void;
    searchRef: RefObject<HTMLInputElement>;
}) => {
    const { t } = useTranslation();
    const { status } = useStatus();
    const [q, setQ] = useState("");
    const peers = useMemo(() => {
        const needle = q.trim().toLowerCase();
        return (status?.peers ?? [])
            .filter((p) => p.fqdn)
            .filter(
                (p) => !needle || p.fqdn.toLowerCase().includes(needle) || p.ip.includes(needle),
            )
            .sort((a, b) => {
                const on =
                    Number(b.connStatus === "Connected") - Number(a.connStatus === "Connected");
                return on || a.fqdn.localeCompare(b.fqdn);
            });
    }, [status?.peers, q]);

    return (
        <div className={"overflow-hidden rounded-md border border-nb-gray-900"}>
            <div className={"border-b border-nb-gray-900 px-3"}>
                <SearchInput
                    ref={searchRef}
                    placeholder={t("birdDrop.send.search")}
                    aria-label={t("birdDrop.send.search")}
                    iconSize={14}
                    value={q}
                    onChange={(e) => setQ(e.target.value)}
                />
            </div>
            <div role={"listbox"} className={"max-h-40 overflow-y-auto"}>
                {peers.length === 0 && (
                    <p className={"px-3.5 py-3 text-xs text-nb-gray-400"}>
                        {t("birdDrop.send.noPeers")}
                    </p>
                )}
                {peers.map((p) => {
                    const online = p.connStatus === "Connected";
                    const on = p.fqdn === selected;
                    return (
                        <button
                            key={p.pubKey}
                            type={"button"}
                            role={"option"}
                            aria-selected={on}
                            disabled={!online}
                            onClick={() => onSelect(p.fqdn)}
                            className={cn(
                                "flex w-full min-w-0 cursor-pointer items-center gap-2.5 px-3.5 py-1.5 text-start outline-hidden",
                                "focus-visible:bg-nb-gray-900/60",
                                on ? "bg-nb-gray-900/60" : "hover:bg-nb-gray-900/40",
                                !online && "opacity-40",
                            )}
                        >
                            <span
                                aria-hidden={"true"}
                                className={cn(
                                    "h-2 w-2 shrink-0 rounded-full",
                                    online ? "bg-green-400" : "bg-nb-gray-500",
                                )}
                            />
                            <span className={"flex min-w-0 flex-1 flex-col leading-tight"}>
                                <span
                                    className={
                                        "truncate text-[0.81rem] font-medium text-nb-gray-100"
                                    }
                                >
                                    {shortenDns(p.fqdn)}
                                </span>
                                <span
                                    className={cn(
                                        "text-xs text-nb-gray-400",
                                        online && "font-mono",
                                    )}
                                >
                                    {online
                                        ? p.ip.replace(/\/\d+$/, "")
                                        : t("birdDrop.peer.offline")}
                                </span>
                            </span>
                            <span className={"flex w-4 justify-end"}>
                                {on && (
                                    <CheckIcon
                                        size={14}
                                        aria-hidden={"true"}
                                        className={"text-netbird"}
                                    />
                                )}
                            </span>
                        </button>
                    );
                })}
            </div>
        </div>
    );
};

const pathMeta = (t: ReturnType<typeof useTranslation>["t"], p: BirdDropPath) =>
    p.kind === BirdDropKind.BirdDropKindFolder && p.files
        ? `${t("birdDrop.row.files", { count: p.files })} · ${formatBytes(p.size, 1)}`
        : formatBytes(p.size, 1);

export const PickedItem = ({ picked, onClear }: { picked: Picked; onClear: () => void }) => {
    const { t } = useTranslation();
    const Icon = kindIcon(picked.path.kind);
    return (
        <div className={"flex items-center gap-2.5 rounded-md border border-nb-gray-900 px-3 py-2"}>
            <Icon size={14} aria-hidden={"true"} className={"shrink-0 text-nb-gray-300"} />
            <span className={"flex min-w-0 flex-1 flex-col leading-tight"}>
                <span
                    className={"truncate text-[0.81rem] font-medium text-nb-gray-100"}
                    title={picked.path.path}
                >
                    {picked.path.name}
                </span>
                <span className={"text-xs text-nb-gray-400"}>
                    {pathMeta(t, picked.path)}
                    {picked.pasted && ` · ${t("birdDrop.send.pasted")}`}
                </span>
            </span>
            <button
                type={"button"}
                aria-label={t("birdDrop.send.remove")}
                title={t("birdDrop.send.remove")}
                onClick={onClear}
                className={
                    "cursor-pointer rounded-md p-1.5 text-nb-gray-400 transition-colors hover:text-nb-gray-100"
                }
            >
                <XIcon size={14} aria-hidden={"true"} />
            </button>
        </div>
    );
};

export const DropZone = ({
    kind,
    onBrowse,
}: {
    kind: PathKind;
    onBrowse: (k: PathKind) => void;
}) => {
    const { t } = useTranslation();
    return (
        <div
            className={cn(
                "flex flex-wrap items-center justify-center gap-x-3 gap-y-2 rounded-md px-4 py-3",
                "border border-dashed border-gray-500/40 bg-nb-gray-900/30",
            )}
        >
            <UploadIcon size={14} aria-hidden={"true"} className={"text-nb-gray-300"} />
            <span className={"text-sm text-nb-gray-400"}>
                {kind === BirdDropKind.BirdDropKindFolder
                    ? t("birdDrop.send.dropFolder")
                    : t("birdDrop.send.dropFile")}
            </span>
            <Button variant={"secondary"} size={"xs"} onClick={() => onBrowse(kind)}>
                {t("birdDrop.send.browse")}
            </Button>
        </div>
    );
};

export const ClipboardContent = ({
    clip,
    onRefresh,
    onUsePaths,
}: {
    clip: BirdDropClipboard | null;
    onRefresh: () => void;
    onUsePaths: (paths: BirdDropPath[]) => void;
}) => {
    const { t } = useTranslation();
    if (clip?.paths?.length) {
        const item = clip.paths[0];
        const Icon = kindIcon(item.kind);
        return (
            <div
                className={"flex flex-col gap-2.5 rounded-md border border-nb-gray-900 px-3 py-2.5"}
            >
                <span className={"text-xs text-nb-gray-400"}>{t("birdDrop.send.copiedPath")}</span>
                <div className={"flex items-center gap-2.5"}>
                    <Icon size={14} aria-hidden={"true"} className={"shrink-0 text-nb-gray-300"} />
                    <span className={"flex min-w-0 flex-1 flex-col leading-tight"}>
                        <span className={"truncate text-[0.81rem] font-medium text-nb-gray-100"}>
                            {item.name}
                        </span>
                        <span className={"text-xs text-nb-gray-400"}>{pathMeta(t, item)}</span>
                    </span>
                    <Button
                        variant={"secondary"}
                        size={"xs"}
                        onClick={() => clip.paths && onUsePaths(clip.paths)}
                    >
                        {item.kind === BirdDropKind.BirdDropKindFolder
                            ? t("birdDrop.send.sendAsFolder")
                            : t("birdDrop.send.sendAsFile")}
                    </Button>
                </div>
            </div>
        );
    }
    const text = clip?.text ?? "";
    return (
        <div className={"flex flex-col gap-2 rounded-md border border-nb-gray-900 px-3 py-2.5"}>
            <div className={"flex items-center gap-2"}>
                <span className={"flex-1 text-xs text-nb-gray-400"}>
                    {text
                        ? t("birdDrop.send.clipboardFrom", { count: [...text].length })
                        : t("birdDrop.send.clipboardEmpty")}
                </span>
                <button
                    type={"button"}
                    aria-label={t("birdDrop.send.readAgain")}
                    title={t("birdDrop.send.readAgain")}
                    onClick={onRefresh}
                    className={
                        "cursor-pointer rounded-md p-1 text-nb-gray-400 hover:text-nb-gray-100"
                    }
                >
                    <RefreshCwIcon size={12} aria-hidden={"true"} />
                </button>
            </div>
            {text && (
                <p
                    className={
                        "line-clamp-3 font-mono text-xs leading-relaxed break-all text-nb-gray-200"
                    }
                >
                    {text}
                </p>
            )}
        </div>
    );
};
