import { useCallback, useEffect, useMemo, useState, type ComponentType } from "react";
import { Events } from "@wailsio/runtime";
import { ClipboardIcon, FileIcon, FolderIcon, type LucideProps } from "lucide-react";
import { BirdDrop, BirdDropLink, Preferences } from "@bindings/services";
import {
    BirdDropKind,
    BirdDropLinkState,
    BirdDropState,
    BirdDropTransferState,
    type BirdDropOffer,
    type BirdDropTransfer,
} from "@bindings/services/models.js";

export const EVENT_BIRDDROP_OFFERS = "netbird:birddrop:offers";
export const EVENT_BIRDDROP_TRANSFER = "netbird:birddrop:transfer";
export const EVENT_BIRDDROP_DROPPED = "netbird:birddrop:dropped";
export const EVENT_BIRDDROP_LINK = "netbird:birddrop:link";

export type Offer = BirdDropOffer & { viaLink?: boolean };
export type ShownState = Omit<BirdDropState, "offers"> & { offers: Offer[] };

export const kindIcon = (kind: BirdDropKind): ComponentType<LucideProps> => {
    switch (kind) {
        case BirdDropKind.BirdDropKindFolder:
            return FolderIcon;
        case BirdDropKind.BirdDropKindClipboard:
            return ClipboardIcon;
        default:
            return FileIcon;
    }
};

export const isClipboard = (kind: BirdDropKind) => kind === BirdDropKind.BirdDropKindClipboard;

const FINAL: ReadonlySet<BirdDropTransferState> = new Set([
    BirdDropTransferState.BirdDropDone,
    BirdDropTransferState.BirdDropDeclined,
    BirdDropTransferState.BirdDropTimedOut,
    BirdDropTransferState.BirdDropCanceled,
    BirdDropTransferState.BirdDropFailed,
]);

export const isFinished = (t: BirdDropTransfer) => FINAL.has(t.state);

export const percentOf = (done: number, total: number) =>
    total > 0 ? Math.min(100, Math.floor((done / total) * 100)) : 0;

const upsert = (list: BirdDropTransfer[], t: BirdDropTransfer): BirdDropTransfer[] => {
    const i = list.findIndex((x) => x.id === t.id);
    if (i < 0) return [t, ...list];
    const next = list.slice();
    next[i] = t;
    return next;
};

export const useBirdDropLink = () => {
    const [link, setLink] = useState<BirdDropLinkState>(() => new BirdDropLinkState());

    useEffect(() => {
        let cancelled = false;
        const off = Events.On(EVENT_BIRDDROP_LINK, (e: { data: BirdDropLinkState }) =>
            setLink(BirdDropLinkState.createFrom(e.data)),
        );
        BirdDropLink.State()
            .then((s) => !cancelled && setLink(s))
            .catch((err: unknown) => console.warn("[BirdDrop] read link failed", err));
        return () => {
            cancelled = true;
            off();
        };
    }, []);

    return link;
};

export const useBirdDrop = () => {
    const [state, setState] = useState<BirdDropState>(() => new BirdDropState());
    const link = useBirdDropLink();
    const [transfers, setTransfers] = useState<BirdDropTransfer[]>([]);

    useEffect(() => {
        let cancelled = false;
        const offState = Events.On(EVENT_BIRDDROP_OFFERS, (e: { data: BirdDropState }) =>
            setState(BirdDropState.createFrom(e.data)),
        );
        const offTransfer = Events.On(EVENT_BIRDDROP_TRANSFER, (e: { data: BirdDropTransfer }) =>
            setTransfers((list) => upsert(list, e.data)),
        );
        BirdDrop.State()
            .then((s) => !cancelled && setState(s))
            .catch((err: unknown) => console.warn("[BirdDrop] read state failed", err));
        BirdDrop.Transfers()
            .then((list) => {
                if (cancelled) return;
                // Events that arrived meanwhile are newer than the snapshot.
                setTransfers((live) => live.reduce(upsert, list ?? []));
            })
            .catch((err: unknown) => console.warn("[BirdDrop] read transfers failed", err));
        return () => {
            cancelled = true;
            offState();
            offTransfer();
        };
    }, []);

    const clearFinished = useCallback(() => {
        BirdDrop.ClearFinished()
            .then((list) => setTransfers(list ?? []))
            .catch((err: unknown) => console.warn("[BirdDrop] clear failed", err));
    }, []);

    const shown = useMemo((): ShownState => {
        const receiving = new Set(
            transfers.filter((t) => t.offerId && !isFinished(t)).map((t) => t.offerId),
        );
        const offers: Offer[] = [
            ...(state.offers ?? []),
            ...(link.offers ?? []).map((o) => ({ ...o, viaLink: true })),
        ];
        return { ...state, offers: offers.filter((o) => !receiving.has(o.id)) };
    }, [state, link, transfers]);

    return { state: shown, transfers, clearFinished };
};

export const saveFolder = async (): Promise<string> => {
    const prefs = await Preferences.Get();
    return prefs?.birdDrop?.saveDir || (await BirdDrop.DefaultSaveDir());
};

/** Resolves where an accepted item goes; "" means the user closed the picker. */
const destination = async (folder?: string, title?: string): Promise<string> => {
    if (folder) return folder;
    const prefs = await Preferences.Get();
    if (prefs?.birdDrop?.askWhereToSave) {
        return BirdDrop.ChooseSaveFolder(title ?? "");
    }
    return saveFolder();
};

export const accept = async (offer: Offer, folder?: string, title?: string): Promise<string> => {
    const dest = isClipboard(offer.kind) ? "" : await destination(folder, title);
    if (!isClipboard(offer.kind) && !dest) return "";
    if (offer.viaLink) {
        await BirdDropLink.Accept(offer.id, dest);
        return offer.id;
    }
    return BirdDrop.Receive(offer.id, dest);
};

export const reject = (offer: Offer) =>
    offer.viaLink ? BirdDropLink.Reject(offer.id) : BirdDrop.Reject(offer.id);

export const visibleName = (name: string): string => name.replace(/\p{Cf}/gu, "");
