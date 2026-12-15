import { useCallback, useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { useSearchParams } from "react-router-dom";
import { Events } from "@wailsio/runtime";
import { BirdDrop, BirdDropLink, Preferences, WindowManager } from "@bindings/services";
import {
    BirdDropKind,
    type BirdDropLinkState,
    type BirdDropOffer,
    type BirdDropState,
} from "@bindings/services/models.js";
import { Button } from "@/components/buttons/Button";
import { ConfirmDialog } from "@/components/dialog/ConfirmDialog";
import { DialogActions } from "@/components/dialog/DialogActions";
import { DialogDescription } from "@/components/dialog/DialogDescription";
import { DialogHeading } from "@/components/dialog/DialogHeading";
import { useAutoSizeWindow } from "@/hooks/useAutoSizeWindow";
import { errorDialogFor } from "@/lib/errors";
import { formatBytes, shortenDns } from "@/lib/formatters";
import {
    accept,
    EVENT_BIRDDROP_LINK,
    EVENT_BIRDDROP_OFFERS,
    isClipboard,
    kindIcon,
    type Offer,
    reject,
    saveFolder,
    visibleName,
} from "@/modules/birddrop/birddropUtils";

const WINDOW_WIDTH = 400;
const ARMING_MS = 800;

const close = () => {
    WindowManager.CloseBirdDropOffer().catch((err: unknown) =>
        console.error("[BirdDrop] close offer window failed", err),
    );
};

const headingKey = (kind: BirdDropKind) => {
    switch (kind) {
        case BirdDropKind.BirdDropKindFolder:
            return "birdDrop.offer.titleFolder";
        case BirdDropKind.BirdDropKindClipboard:
            return "birdDrop.offer.titleClipboard";
        default:
            return "birdDrop.offer.titleFile";
    }
};

export default function BirdDropOfferDialog() {
    const { t } = useTranslation();
    const [params] = useSearchParams();
    const id = params.get("id") ?? "";
    const [offer, setOffer] = useState<Offer | null>(null);
    const [folder, setFolder] = useState("");
    const [ask, setAsk] = useState(false);
    const [busy, setBusy] = useState(false);
    const [armed, setArmed] = useState(false);
    const contentRef = useAutoSizeWindow<HTMLDivElement>(WINDOW_WIDTH, offer !== null);
    const busyRef = useRef(false);
    busyRef.current = busy;

    useEffect(() => {
        let cancelled = false;
        setOffer(null);
        setBusy(false);
        setArmed(false);
        let fromPeers: BirdDropOffer[] | null = null;
        let fromLink: Offer[] | null = null;
        const linkOffers = (s: BirdDropLinkState): Offer[] =>
            (s.offers ?? []).map((o) => ({ ...o, viaLink: true }));
        const apply = () => {
            if (cancelled || fromPeers === null || fromLink === null) return;
            const o = fromPeers.find((x) => x.id === id) ?? fromLink.find((x) => x.id === id);
            if (!o && !busyRef.current) {
                close();
                return;
            }
            if (o) setOffer(o);
        };
        const offPeers = Events.On(EVENT_BIRDDROP_OFFERS, (e: { data: BirdDropState }) => {
            fromPeers = e.data.offers ?? [];
            apply();
        });
        const offLink = Events.On(EVENT_BIRDDROP_LINK, (e: { data: BirdDropLinkState }) => {
            fromLink = linkOffers(e.data);
            apply();
        });
        BirdDrop.State()
            .then((s) => {
                fromPeers ??= s.offers ?? [];
                apply();
            })
            .catch((err: unknown) => console.error("[BirdDrop] read state failed", err));
        BirdDropLink.State()
            .then((s) => {
                fromLink ??= linkOffers(s);
                apply();
            })
            .catch((err: unknown) => console.error("[BirdDrop] read link failed", err));
        Preferences.Get()
            .then(async (prefs) => {
                const askEach = !!prefs?.birdDrop?.askWhereToSave;
                const f = askEach ? "" : await saveFolder();
                if (cancelled) return;
                setAsk(askEach);
                setFolder(f);
            })
            .catch((err: unknown) => console.warn("[BirdDrop] read save folder failed", err));
        const timer = globalThis.setTimeout(() => setArmed(true), ARMING_MS);
        return () => {
            cancelled = true;
            offPeers();
            offLink();
            globalThis.clearTimeout(timer);
        };
    }, [id]);

    const run = useCallback(
        async (f: () => Promise<string | void>, errorKey: string) => {
            if (busyRef.current) return;
            setBusy(true);
            try {
                if ((await f()) === "") {
                    setBusy(false);
                    return;
                }
                close();
            } catch (err) {
                setBusy(false);
                await errorDialogFor(t(errorKey), err);
            }
        },
        [t],
    );

    useEffect(() => {
        const onKeyDown = (e: KeyboardEvent) => {
            if (e.key !== "Escape") return;
            e.preventDefault();
            close();
        };
        globalThis.addEventListener("keydown", onKeyDown);
        return () => globalThis.removeEventListener("keydown", onKeyDown);
    }, []);

    if (!offer) return null;
    const clip = isClipboard(offer.kind);
    const Icon = kindIcon(offer.kind);

    const changeFolder = async () => {
        try {
            const p = await BirdDrop.ChooseSaveFolder(t("birdDrop.offer.chooseFolder"));
            if (p) setFolder(p);
        } catch (err) {
            await errorDialogFor(t("birdDrop.error.readTitle"), err);
        }
    };

    return (
        <ConfirmDialog
            ref={contentRef}
            aria-labelledby={"nb-birddrop-offer-title"}
            className={"w-full items-stretch"}
        >
            <div className={"flex flex-col gap-1"}>
                <DialogHeading id={"nb-birddrop-offer-title"} align={"start"}>
                    {t(headingKey(offer.kind), { peer: shortenDns(offer.from) || offer.from })}
                </DialogHeading>
                {(clip || offer.viaLink) && (
                    <DialogDescription align={"start"}>
                        {offer.viaLink
                            ? t("birdDrop.offer.viaLink")
                            : t("birdDrop.offer.descriptionClipboard")}
                    </DialogDescription>
                )}
            </div>
            <div className={"w-full rounded-md border border-nb-gray-900 text-start"}>
                <div className={"flex items-center gap-2.5 px-4 py-3"}>
                    <Icon size={15} aria-hidden={"true"} className={"shrink-0 text-nb-gray-300"} />
                    <div className={"flex min-w-0 flex-1 flex-col leading-tight"}>
                        <span
                            className={"truncate text-[0.81rem] font-medium text-nb-gray-100"}
                            title={visibleName(offer.name)}
                        >
                            {clip ? t("birdDrop.clipboardText") : visibleName(offer.name)}
                        </span>
                        <span className={"text-xs text-nb-gray-400"}>
                            {formatBytes(offer.size, 1)}
                        </span>
                    </div>
                </div>
                {!clip && !ask && (
                    <div
                        className={
                            "flex items-center gap-2.5 border-t border-nb-gray-900 px-4 py-2.5"
                        }
                    >
                        <span className={"text-xs text-nb-gray-400"}>
                            {t("birdDrop.offer.saveTo")}
                        </span>
                        <span
                            className={"min-w-0 flex-1 truncate font-mono text-xs text-nb-gray-200"}
                            title={folder}
                        >
                            {folder}
                        </span>
                        <Button
                            variant={"secondary"}
                            size={"xs"}
                            disabled={busy}
                            onClick={() => void changeFolder()}
                        >
                            {t("birdDrop.offer.change")}
                        </Button>
                    </div>
                )}
            </div>
            <DialogActions className={"flex-row justify-end gap-2.5"}>
                <Button
                    variant={"secondary"}
                    size={"sm"}
                    disabled={busy}
                    onClick={() => void run(() => reject(offer), "birdDrop.error.rejectTitle")}
                >
                    {t("birdDrop.action.reject")}
                </Button>
                <Button
                    variant={"primary"}
                    size={"sm"}
                    disabled={busy || !armed || (!clip && !ask && !folder)}
                    onClick={() =>
                        void run(
                            () =>
                                accept(
                                    offer,
                                    ask ? undefined : folder,
                                    t("birdDrop.offer.chooseFolder"),
                                ),
                            "birdDrop.error.receiveTitle",
                        )
                    }
                >
                    {clip ? t("birdDrop.action.copyToClipboard") : t("birdDrop.action.accept")}
                </Button>
            </DialogActions>
        </ConfirmDialog>
    );
}
