import { useEffect, useState, type ComponentType, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
import * as ScrollArea from "@radix-ui/react-scroll-area";
import {
    ArrowLeftIcon,
    CheckIcon,
    ChevronDownIcon,
    ChevronRightIcon,
    CopyIcon,
    ExternalLinkIcon,
    FolderOpenIcon,
    InboxIcon,
    LinkIcon,
    type LucideProps,
    SendIcon,
    XIcon,
} from "lucide-react";
import { Browser } from "@wailsio/runtime";
import { BirdDrop as BirdDropSvc, WindowManager } from "@bindings/services";
import {
    BirdDropDirection,
    BirdDropTransferState,
    type BirdDropState,
    type BirdDropTransfer,
} from "@bindings/services/models.js";
import { Button } from "@/components/buttons/Button";
import {
    DropdownMenu,
    DropdownMenuContent,
    DropdownMenuItem,
    DropdownMenuTrigger,
} from "@/components/DropdownMenu";
import { SquareIcon } from "@/components/SquareIcon";
import { useStatus } from "@/contexts/StatusContext";
import { useDirection } from "@/hooks/useDirection";
import { cn } from "@/lib/cn";
import { errorDialogFor } from "@/lib/errors";
import { formatBytes, shortenDns } from "@/lib/formatters";
import i18next from "@/lib/i18n";
import { webLink } from "@/lib/weblink";
import {
    accept,
    isClipboard,
    isFinished,
    kindIcon,
    type Offer,
    percentOf,
    reject,
    type ShownState,
    useBirdDrop,
    visibleName,
} from "@/modules/birddrop/birddropUtils";
import { BirdDropLinkDialog } from "@/modules/birddrop/BirdDropLinkDialog";
import { BirdDropSendDialog } from "@/modules/birddrop/BirdDropSendDialog";

type Translate = ReturnType<typeof useTranslation>["t"];

export const BirdDropDefault = ({ below }: { below: ReactNode }) => {
    const { state, transfers, clearFinished } = useBirdDrop();
    const { status } = useStatus();
    const connected = status?.status === "Connected";
    const [panel, setPanel] = useState(false);
    const [send, setSend] = useState(false);
    const [link, setLink] = useState(false);
    const blocked = state.connected && state.blockedByAdmin;

    return (
        <>
            <div className={"wails-no-draggable absolute inset-x-5 bottom-5 flex flex-col gap-2.5"}>
                <BirdDropCard
                    state={state}
                    transfers={transfers}
                    connected={connected}
                    blocked={blocked}
                    onOpen={() => setPanel(true)}
                />
                {below}
            </div>
            {panel && !blocked && (
                <BirdDropPanel
                    state={state}
                    transfers={transfers}
                    canSend={connected}
                    covered={send || link}
                    onClose={() => setPanel(false)}
                    onSend={() => setSend(true)}
                    onLink={() => setLink(true)}
                    onClear={clearFinished}
                />
            )}
            {link && !blocked && <BirdDropLinkDialog onClose={() => setLink(false)} />}
            {send && !blocked && (
                <BirdDropSendDialog
                    onClose={() => setSend(false)}
                    onSent={() => {
                        setSend(false);
                        setPanel(true);
                    }}
                />
            )}
        </>
    );
};

const peerName = (from: string) => shortenDns(from) || from;

type CardLine = { text: string; progress?: number };

const cardLine = (
    t: Translate,
    state: BirdDropState,
    transfers: BirdDropTransfer[],
    connected: boolean,
): CardLine => {
    const running = transfers.filter((x) => x.state === BirdDropTransferState.BirdDropRunning);
    if (running.length === 1) {
        const x = running[0];
        const p = percentOf(x.transferred, x.total);
        const key =
            x.direction === BirdDropDirection.BirdDropSend
                ? "birdDrop.card.sending"
                : "birdDrop.card.receiving";
        return { text: t(key, { peer: peerName(x.peer), percent: p }), progress: p };
    }
    if (running.length > 1) {
        const done = running.reduce((n, x) => n + x.transferred, 0);
        const total = running.reduce((n, x) => n + x.total, 0);
        const p = percentOf(done, total);
        return {
            text: t("birdDrop.card.many", { count: running.length, percent: p }),
            progress: p,
        };
    }
    if (state.offers.length > 0) {
        return { text: t("birdDrop.card.waitingForYou", { count: state.offers.length }) };
    }
    const waiting = transfers.find((x) => x.state === BirdDropTransferState.BirdDropWaiting);
    if (waiting)
        return { text: t("birdDrop.card.waitingForPeer", { peer: peerName(waiting.peer) }) };
    if (!connected) return { text: t("birdDrop.card.disconnected") };
    if (state.connected && !state.receivingEnabled) return { text: t("birdDrop.card.sendOnly") };
    return { text: t("birdDrop.card.idle") };
};

const BirdDropCard = ({
    state,
    transfers,
    connected,
    blocked,
    onOpen,
}: {
    state: BirdDropState;
    transfers: BirdDropTransfer[];
    connected: boolean;
    blocked: boolean;
    onOpen: () => void;
}) => {
    const { t } = useTranslation();
    const line = blocked
        ? { text: t("birdDrop.card.blocked"), progress: undefined }
        : cardLine(t, state, transfers, connected);
    const badge = blocked ? 0 : state.offers.length;
    return (
        <button
            type={"button"}
            onClick={onOpen}
            disabled={blocked}
            className={cn(
                "flex w-full items-center gap-3 rounded-xl p-2.5 pe-5 text-start outline-hidden",
                "border border-nb-gray-800 bg-nb-gray-940 dark:border-nb-gray-920",
                "transition-colors duration-150 focus-visible:ring-2 focus-visible:ring-netbird/60",
                blocked ? "cursor-not-allowed opacity-60" : "cursor-pointer hover:bg-nb-gray-935",
            )}
        >
            <div
                aria-hidden={"true"}
                className={
                    "relative flex h-9 w-9 shrink-0 items-center justify-center rounded-md bg-nb-gray-900 text-nb-gray-300"
                }
            >
                <SendIcon size={14} />
                {badge > 0 && (
                    <span
                        className={cn(
                            "absolute -inset-e-1.5 -top-1.5 flex h-4 min-w-4 items-center justify-center rounded-full px-1",
                            "bg-netbird text-[10px] font-semibold text-white tabular-nums",
                        )}
                    >
                        {badge}
                    </span>
                )}
            </div>
            <div className={"min-w-0 flex-1"}>
                <span className={"block truncate text-sm font-medium text-nb-gray-100"}>
                    {t("birdDrop.title")}
                </span>
                <span className={"block truncate text-[0.85rem] font-medium text-nb-gray-400"}>
                    {line.text}
                </span>
                {line.progress !== undefined && (
                    <div
                        className={"mt-1.5 h-1 w-full overflow-hidden rounded-full bg-nb-gray-900"}
                    >
                        <div
                            className={"h-full rounded-full bg-netbird"}
                            style={{ width: `${line.progress}%` }}
                        />
                    </div>
                )}
            </div>
            <ChevronRightIcon
                size={16}
                aria-hidden={"true"}
                className={"shrink-0 text-nb-gray-400 rtl:-scale-x-100"}
            />
        </button>
    );
};

const BirdDropPanel = ({
    state,
    transfers,
    canSend,
    covered,
    onClose,
    onSend,
    onLink,
    onClear,
}: {
    state: ShownState;
    transfers: BirdDropTransfer[];
    canSend: boolean;
    covered: boolean;
    onClose: () => void;
    onSend: () => void;
    onLink: () => void;
    onClear: () => void;
}) => {
    const { t } = useTranslation();
    const active = transfers.filter((x) => !isFinished(x));
    const done = transfers.filter(isFinished);
    const empty = state.offers.length === 0 && transfers.length === 0;

    useEffect(() => {
        if (covered) return;
        const onKey = (e: KeyboardEvent) => {
            if (e.key === "Escape") onClose();
        };
        globalThis.addEventListener("keydown", onKey);
        return () => globalThis.removeEventListener("keydown", onKey);
    }, [covered, onClose]);
    return (
        <div
            role={"dialog"}
            aria-label={t("birdDrop.title")}
            className={cn(
                "wails-no-draggable absolute inset-x-5 top-5 bottom-5 z-30 flex flex-col overflow-hidden",
                "rounded-xl border border-nb-gray-800 bg-nb-gray-940 dark:border-nb-gray-920",
            )}
        >
            <div
                className={"flex h-12 shrink-0 items-center gap-3 border-b border-nb-gray-910 px-3"}
            >
                <button
                    type={"button"}
                    onClick={onClose}
                    aria-label={t("birdDrop.panel.back")}
                    className={cn(
                        "flex h-8 w-8 shrink-0 items-center justify-center rounded-md",
                        "text-nb-gray-300 hover:bg-nb-gray-910 hover:text-nb-gray-100",
                        "cursor-pointer outline-hidden transition-colors",
                    )}
                >
                    <ArrowLeftIcon size={16} aria-hidden={"true"} className={"rtl:-scale-x-100"} />
                </button>
                <SendIcon size={14} aria-hidden={"true"} className={"text-netbird"} />
                <span className={"min-w-0 flex-1 truncate text-sm font-medium text-nb-gray-100"}>
                    {t("birdDrop.title")}
                </span>
                <SendMenu canSend={canSend} onSend={onSend} onLink={onLink} />
            </div>
            <ReceiveNotice state={state} />
            {empty ? (
                <EmptyPanel onSend={onSend} canSend={canSend} />
            ) : (
                <Scroll>
                    {state.offers.length > 0 && (
                        <StickyTitle>{t("birdDrop.section.waiting")}</StickyTitle>
                    )}
                    {state.offers.map((o) => (
                        <OfferRow key={o.id} offer={o} />
                    ))}
                    {active.length > 0 && <StickyTitle>{t("birdDrop.section.active")}</StickyTitle>}
                    {active.map((x) => (
                        <ActiveRow key={x.id} transfer={x} />
                    ))}
                    {done.length > 0 && (
                        <StickyTitle
                            action={
                                <button
                                    type={"button"}
                                    onClick={onClear}
                                    className={
                                        "cursor-pointer pt-3 pb-1 text-xs text-nb-gray-400 hover:text-nb-gray-100"
                                    }
                                >
                                    {t("birdDrop.action.clear")}
                                </button>
                            }
                        >
                            {t("birdDrop.section.finished")}
                        </StickyTitle>
                    )}
                    {done.map((x) => (
                        <DoneRow key={x.id} transfer={x} />
                    ))}
                </Scroll>
            )}
        </div>
    );
};

const ReceiveNotice = ({ state }: { state: BirdDropState }) => {
    const { t } = useTranslation();
    if (!state.connected || state.receivingEnabled) return null;
    return (
        <div
            className={
                "flex items-center gap-3 border-b border-nb-gray-910 bg-nb-gray-900/40 px-4 py-2.5"
            }
        >
            <span className={"min-w-0 flex-1 text-xs leading-snug text-nb-gray-400"}>
                {state.blockedByAdmin
                    ? t("birdDrop.panel.blocked")
                    : t("birdDrop.panel.receiveOff")}
            </span>
            {!state.blockedByAdmin && (
                <Button
                    variant={"secondary"}
                    size={"xs"}
                    onClick={() =>
                        WindowManager.OpenSettings("birddrop").catch((err: unknown) =>
                            console.error("[BirdDrop] open settings failed", err),
                        )
                    }
                >
                    {t("birdDrop.panel.settings")}
                </Button>
            )}
        </div>
    );
};

const EmptyPanel = ({ onSend, canSend }: { onSend: () => void; canSend: boolean }) => {
    const { t } = useTranslation();
    return (
        <div className={"flex flex-1 flex-col items-center justify-center gap-3 px-8 text-center"}>
            <SquareIcon icon={InboxIcon} />
            <div className={"flex flex-col gap-1"}>
                <p className={"text-sm font-medium text-nb-gray-100"}>
                    {t("birdDrop.empty.title")}
                </p>
                <p className={"text-xs leading-snug text-nb-gray-400"}>
                    {t("birdDrop.empty.body")}
                </p>
            </div>
            <Button variant={"secondary"} size={"xs"} onClick={onSend} disabled={!canSend}>
                <SendIcon size={12} aria-hidden={"true"} />
                {t("birdDrop.empty.action")}
            </Button>
        </div>
    );
};

const Scroll = ({ children }: { children: ReactNode }) => {
    const dir = useDirection();
    return (
        <ScrollArea.Root dir={dir} type={"auto"} className={"min-h-0 flex-1 overflow-hidden"}>
            <ScrollArea.Viewport className={"h-full w-full [&>div]:block!"}>
                <div className={"pb-3"}>{children}</div>
            </ScrollArea.Viewport>
            <ScrollArea.Scrollbar orientation={"vertical"} className={"flex w-1.5 p-px"}>
                <ScrollArea.Thumb className={"flex-1 rounded-full bg-nb-gray-800"} />
            </ScrollArea.Scrollbar>
        </ScrollArea.Root>
    );
};

const StickyTitle = ({ children, action }: { children: ReactNode; action?: ReactNode }) => (
    <div className={"sticky top-0 z-10 flex items-center bg-nb-gray-940 pe-4"}>
        <p className={"flex-1 px-4 pt-3 pb-1 text-xs font-medium text-nb-gray-400 select-none"}>
            {children}
        </p>
        {action}
    </div>
);

type RowProps = {
    icon: ComponentType<LucideProps>;
    name: string;
    meta: ReactNode;
    trailing?: ReactNode;
    // stack puts the trailing buttons under the text, for rows with two buttons.
    stack?: boolean;
    children?: ReactNode;
};

const Row = ({ icon: Icon, name, meta, trailing, stack, children }: RowProps) => (
    <div
        className={
            "relative flex min-w-0 items-start gap-2.5 py-3 ps-4 pe-3 transition-colors hover:bg-nb-gray-900/40"
        }
    >
        <Icon size={15} aria-hidden={"true"} className={"mt-0.5 shrink-0 text-nb-gray-300"} />
        <div className={"flex min-w-0 flex-1 flex-col leading-tight"}>
            <span
                className={"block truncate text-[0.81rem] font-medium text-nb-gray-100"}
                title={name}
            >
                {name}
            </span>
            <span className={"text-xs leading-snug wrap-break-word text-nb-gray-400"}>{meta}</span>
            {children}
            {stack && trailing && <div className={"mt-2.5 flex gap-2"}>{trailing}</div>}
        </div>
        {!stack && trailing && (
            <div className={"flex shrink-0 items-center gap-2 self-center"}>{trailing}</div>
        )}
    </div>
);

const Peer = ({ children }: { children: ReactNode }) => (
    <span className={"text-nb-gray-200"}>{children}</span>
);

const itemName = (t: Translate, name: string, kind: BirdDropTransfer["kind"]) =>
    isClipboard(kind) ? t("birdDrop.clipboardText") : visibleName(name);

const report = (title: string) => (err: unknown) => {
    errorDialogFor(title, err).catch((e: unknown) => console.error("[BirdDrop] error dialog", e));
};

const SendMenu = ({
    canSend,
    onSend,
    onLink,
}: {
    canSend: boolean;
    onSend: () => void;
    onLink: () => void;
}) => {
    const { t } = useTranslation();
    return (
        <DropdownMenu modal={false}>
            <DropdownMenuTrigger asChild disabled={!canSend}>
                <Button variant={"primary"} size={"xs"} disabled={!canSend}>
                    <SendIcon size={12} aria-hidden={"true"} />
                    {t("birdDrop.action.send")}
                    <ChevronDownIcon size={12} aria-hidden={"true"} className={"-me-1"} />
                </Button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align={"end"} sideOffset={6} className={"min-w-56 select-none"}>
                <DropdownMenuItem onClick={onSend}>
                    <div className={"flex items-center gap-2"}>
                        <SendIcon size={14} aria-hidden={"true"} />
                        {t("birdDrop.action.sendToPeer")}
                    </div>
                </DropdownMenuItem>
                <DropdownMenuItem onClick={onLink}>
                    <div className={"flex items-center gap-2"}>
                        <LinkIcon size={14} aria-hidden={"true"} />
                        {t("birdDrop.action.viaLink")}
                    </div>
                </DropdownMenuItem>
            </DropdownMenuContent>
        </DropdownMenu>
    );
};

const OfferRow = ({ offer }: { offer: Offer }) => {
    const { t } = useTranslation();
    const [busy, setBusy] = useState(false);
    const act = (f: () => Promise<unknown>, errorKey: string) => {
        setBusy(true);
        f()
            .catch(report(t(errorKey)))
            .finally(() => setBusy(false));
    };
    return (
        <Row
            icon={kindIcon(offer.kind)}
            name={itemName(t, offer.name, offer.kind)}
            meta={
                <>
                    {t("birdDrop.row.from")} <Peer>{peerName(offer.from)}</Peer> ·{" "}
                    {offer.viaLink && <>{t("birdDrop.row.viaLink")} · </>}
                    {formatBytes(offer.size, 1)}
                </>
            }
            stack
            trailing={
                <>
                    <Button
                        variant={"secondary"}
                        size={"xs"}
                        disabled={busy}
                        onClick={() => act(() => reject(offer), "birdDrop.error.rejectTitle")}
                    >
                        {t("birdDrop.action.reject")}
                    </Button>
                    <Button
                        variant={"primary"}
                        size={"xs"}
                        disabled={busy}
                        onClick={() =>
                            act(
                                () => accept(offer, undefined, t("birdDrop.offer.chooseFolder")),
                                "birdDrop.error.receiveTitle",
                            )
                        }
                    >
                        {isClipboard(offer.kind)
                            ? t("birdDrop.action.copyToClipboard")
                            : t("birdDrop.action.accept")}
                    </Button>
                </>
            }
        />
    );
};

const ActiveRow = ({ transfer: x }: { transfer: BirdDropTransfer }) => {
    const { t } = useTranslation();
    const sending = x.direction === BirdDropDirection.BirdDropSend;
    const cancel = () =>
        BirdDropSvc.Cancel(x.id).catch((err: unknown) =>
            console.error("[BirdDrop] cancel failed", err),
        );
    const direction = sending ? t("birdDrop.row.to") : t("birdDrop.row.from");

    if (x.state === BirdDropTransferState.BirdDropWaiting) {
        return (
            <Row
                icon={kindIcon(x.kind)}
                name={itemName(t, x.name, x.kind)}
                meta={
                    <>
                        {direction} <Peer>{peerName(x.peer)}</Peer> ·{" "}
                        {t("birdDrop.row.waitingForAccept")}
                    </>
                }
                stack
                trailing={
                    <Button variant={"secondary"} size={"xs"} onClick={cancel}>
                        {t("birdDrop.action.withdraw")}
                    </Button>
                }
            />
        );
    }
    const amount =
        x.total > 0
            ? t("birdDrop.row.progress", {
                  done: formatBytes(x.transferred, 1),
                  total: formatBytes(x.total, 1),
              })
            : formatBytes(x.transferred, 1);
    return (
        <Row
            icon={kindIcon(x.kind)}
            name={itemName(t, x.name, x.kind)}
            meta={
                <>
                    {direction} <Peer>{peerName(x.peer)}</Peer> · {amount}
                </>
            }
            trailing={
                <button
                    type={"button"}
                    aria-label={t("birdDrop.action.cancel")}
                    title={t("birdDrop.action.cancel")}
                    onClick={cancel}
                    className={
                        "cursor-pointer rounded-md p-1.5 text-nb-gray-400 transition-colors hover:text-nb-gray-100"
                    }
                >
                    <XIcon size={14} aria-hidden={"true"} />
                </button>
            }
        >
            <div className={"mt-2 h-1 w-full overflow-hidden rounded-full bg-nb-gray-900"}>
                <div
                    className={"h-full rounded-full bg-netbird"}
                    style={{ width: `${percentOf(x.transferred, x.total)}%` }}
                />
            </div>
        </Row>
    );
};

const endLabel = (t: Translate, x: BirdDropTransfer): string => {
    const sending = x.direction === BirdDropDirection.BirdDropSend;
    switch (x.state) {
        case BirdDropTransferState.BirdDropDeclined:
            return t("birdDrop.state.rejected");
        case BirdDropTransferState.BirdDropTimedOut:
            return t("birdDrop.state.timedOut");
        case BirdDropTransferState.BirdDropCanceled:
            return sending && x.transferred === 0
                ? t("birdDrop.state.withdrawn")
                : t("birdDrop.state.canceled");
        default:
            return t("birdDrop.state.failed");
    }
};

const DoneRow = ({ transfer: x }: { transfer: BirdDropTransfer }) => {
    const { t } = useTranslation();
    const clip = isClipboard(x.kind);
    const link = clip ? webLink(x.clipboardText ?? "") : "";
    const ok = x.state === BirdDropTransferState.BirdDropDone;
    const received = x.direction === BirdDropDirection.BirdDropReceive;
    const verb = received ? t("birdDrop.row.from") : t("birdDrop.row.sentTo");
    const size = x.total || x.transferred;
    const meta = (
        <>
            {verb} <Peer>{peerName(x.peer)}</Peer>
            {size > 0 && <> · {formatBytes(size, 1)}</>}
            {ok && received && !clip && x.files ? (
                <> · {t("birdDrop.row.files", { count: x.files })}</>
            ) : null}
            {ok && received && clip && !x.message && <> · {t("birdDrop.row.copied")}</>}
        </>
    );

    if (ok && received) {
        return (
            <Row
                icon={kindIcon(x.kind)}
                name={link || itemName(t, x.name, x.kind)}
                meta={meta}
                trailing={
                    clip ? (
                        <span className={"flex items-center gap-1.5"}>
                            <RowIconButton
                                icon={CopyIcon}
                                label={t("birdDrop.action.copyAgain")}
                                onClick={() => {
                                    BirdDropSvc.CopyText(x.clipboardText ?? "").catch(
                                        (err: unknown) =>
                                            console.error("[BirdDrop] copy failed", err),
                                    );
                                }}
                            />
                            {link && (
                                <RowIconButton
                                    icon={ExternalLinkIcon}
                                    label={`${t("birdDrop.action.openLink")}: ${link}`}
                                    onClick={() => {
                                        Browser.OpenURL(link).catch((err: unknown) =>
                                            console.error("[BirdDrop] open link failed", err),
                                        );
                                    }}
                                />
                            )}
                        </span>
                    ) : x.savedAs ? (
                        <RowIconButton
                            icon={FolderOpenIcon}
                            label={t("birdDrop.action.showInFolder")}
                            onClick={() => {
                                BirdDropSvc.Reveal(x.savedAs ?? "").catch(
                                    report(i18next.t("birdDrop.error.revealTitle")),
                                );
                            }}
                        />
                    ) : undefined
                }
            />
        );
    }
    return (
        <Row
            icon={kindIcon(x.kind)}
            name={itemName(t, x.name, x.kind)}
            meta={
                x.message ? (
                    <>
                        {meta} · {x.message}
                    </>
                ) : (
                    meta
                )
            }
            trailing={
                ok ? (
                    <span className={"flex items-center gap-1 text-xs text-green-400"}>
                        <CheckIcon size={12} aria-hidden={"true"} />
                        {t("birdDrop.state.delivered")}
                    </span>
                ) : (
                    <span className={"text-xs text-nb-gray-400"}>{endLabel(t, x)}</span>
                )
            }
        />
    );
};

const RowIconButton = ({
    icon: Icon,
    label,
    onClick,
}: {
    icon: ComponentType<LucideProps>;
    label: string;
    onClick: () => void;
}) => (
    <button
        type={"button"}
        aria-label={label}
        title={label}
        onClick={onClick}
        className={cn(
            "flex h-8 w-8 cursor-pointer items-center justify-center rounded-md",
            "border border-gray-700/40 bg-nb-gray-920 text-nb-gray-300",
            "transition-colors hover:bg-nb-gray-910 hover:text-nb-gray-50",
        )}
    >
        <Icon size={14} aria-hidden={"true"} />
    </button>
);
