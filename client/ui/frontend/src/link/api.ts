export type SharedItem = { name: string; kind: string; size: number; files?: number };

export type LinkInfo = {
    name: string;
    mode: "receive" | "share" | "";
    pinRequired: boolean;
    pinLocked: boolean;
    authorized: boolean;
    share?: SharedItem;
    shareText?: string;
};

export type OfferState =
    "pending" | "accepted" | "uploading" | "rejected" | "canceled" | "done" | "failed";

export type OfferStatus = { state: OfferState; message?: string };

export class LinkError extends Error {
    constructor(
        readonly status: number,
        message: string,
    ) {
        super(message);
    }
}

const fail = async (res: Response): Promise<never> => {
    let message = "";
    try {
        message = ((await res.json()) as { error?: string }).error ?? "";
    } catch {
        // Not a JSON error body.
    }
    throw new LinkError(res.status, message);
};

const request = async (path: string, init?: RequestInit): Promise<Response> => {
    const res = await fetch(path, { credentials: "same-origin", ...init });
    if (!res.ok) await fail(res);
    return res;
};

const postJSON = (path: string, body: unknown) =>
    request(path, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
    });

export const getInfo = async (): Promise<LinkInfo> =>
    (await request("api/info")).json() as Promise<LinkInfo>;

export const sendPIN = async (pin: string): Promise<void> => {
    await postJSON("api/pin", { pin });
};

export const createOffer = async (name: string, size: number, kind: "file" | "text") =>
    ((await (await postJSON("api/offers", { name, size, kind })).json()) as { id: string }).id;

export const cancelOffer = async (id: string): Promise<void> => {
    await request(`api/offers/${encodeURIComponent(id)}`, { method: "DELETE" });
};

export const watchOffer = (
    id: string,
    onStatus: (s: OfferStatus) => void,
    onLost: () => void,
): (() => void) => {
    const es = new EventSource(`api/offers/${encodeURIComponent(id)}/events`);
    let finished = false;
    es.onmessage = (e: MessageEvent<string>) => {
        const s = JSON.parse(e.data) as OfferStatus;
        if (!["pending", "accepted", "uploading"].includes(s.state)) {
            finished = true;
            es.close();
        }
        onStatus(s);
    };
    es.onerror = () => {
        if (!finished && es.readyState === EventSource.CLOSED) onLost();
    };
    return () => {
        finished = true;
        es.close();
    };
};

export const upload = (
    id: string,
    body: Blob | string,
    onProgress: (sent: number) => void,
): { done: Promise<void>; abort: () => void } => {
    const xhr = new XMLHttpRequest();
    const done = new Promise<void>((resolve, reject) => {
        xhr.open("PUT", `api/offers/${encodeURIComponent(id)}`);
        xhr.setRequestHeader(
            "Content-Type",
            typeof body === "string" ? "text/plain;charset=utf-8" : "application/octet-stream",
        );
        xhr.upload.onprogress = (e) => onProgress(e.loaded);
        xhr.onload = () => {
            if (xhr.status >= 200 && xhr.status < 300) return resolve();
            let message = "";
            try {
                message = (JSON.parse(xhr.responseText) as { error?: string }).error ?? "";
            } catch {
                // Not a JSON error body.
            }
            reject(new LinkError(xhr.status, message));
        };
        xhr.onerror = () => reject(new LinkError(0, ""));
        xhr.onabort = () => reject(new LinkError(0, "aborted"));
        xhr.send(body);
    });
    return { done, abort: () => xhr.abort() };
};
