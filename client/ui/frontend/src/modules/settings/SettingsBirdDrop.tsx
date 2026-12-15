import { useCallback, useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { Events } from "@wailsio/runtime";
import { FolderIcon } from "lucide-react";
import { BirdDrop, Preferences } from "@bindings/services";
import { BirdDropPreferences, type UIPreferences } from "@bindings/preferences/models.js";
import { Button } from "@/components/buttons/Button";
import FancyToggleSwitch from "@/components/switches/FancyToggleSwitch";
import { HelpText } from "@/components/typography/HelpText";
import { Label } from "@/components/typography/Label";
import { useSettings } from "@/contexts/SettingsContext.tsx";
import { errorDialogFor } from "@/lib/errors";
import { SectionGroup } from "@/modules/settings/SettingsSection.tsx";
import { useBirdDrop } from "@/modules/birddrop/birddropUtils";

const useBirdDropPrefs = () => {
    const [prefs, setPrefs] = useState<BirdDropPreferences>(() => new BirdDropPreferences());
    const [defaultDir, setDefaultDir] = useState("");

    useEffect(() => {
        let cancelled = false;
        Preferences.Get()
            .then((p) => !cancelled && setPrefs(new BirdDropPreferences(p?.birdDrop)))
            .catch((err: unknown) => console.warn("[SettingsBirdDrop] load preferences", err));
        BirdDrop.DefaultSaveDir()
            .then((d) => !cancelled && setDefaultDir(d))
            .catch((err: unknown) => console.warn("[SettingsBirdDrop] read Downloads", err));
        const off = Events.On("netbird:preferences:changed", (e: { data?: UIPreferences }) => {
            if (e.data?.birdDrop) setPrefs(new BirdDropPreferences(e.data.birdDrop));
        });
        return () => {
            cancelled = true;
            off();
        };
    }, []);

    const update = useCallback(
        async (patch: Partial<BirdDropPreferences>) => {
            const next = new BirdDropPreferences({ ...prefs, ...patch });
            setPrefs(next);
            try {
                await Preferences.SetBirdDrop(next);
            } catch (err) {
                setPrefs(prefs);
                throw err;
            }
        },
        [prefs],
    );

    return { prefs, defaultDir, update };
};

export function SettingsBirdDrop() {
    const { t } = useTranslation();
    const { config, saveField } = useSettings();
    const { prefs, defaultDir, update } = useBirdDropPrefs();
    const { state } = useBirdDrop();
    const blocked = state.connected && state.blockedByAdmin;
    const enabled = config.allowBirdDrop && !blocked;

    const save = (patch: Partial<BirdDropPreferences>) => {
        update(patch).catch((err: unknown) =>
            errorDialogFor(t("settings.error.saveTitle"), err).catch(console.error),
        );
    };

    const chooseFolder = async () => {
        try {
            const p = await BirdDrop.ChooseSaveFolder(t("settings.birdDrop.saveDir.choose"));
            if (p) save({ saveDir: p });
        } catch (err) {
            await errorDialogFor(t("settings.error.saveTitle"), err);
        }
    };

    return (
        <>
            <SectionGroup title={t("settings.birdDrop.section.birdDrop")}>
                <FancyToggleSwitch
                    value={enabled}
                    onChange={(v) => void saveField("allowBirdDrop", v)}
                    label={t("settings.birdDrop.enable.label")}
                    helpText={t("settings.birdDrop.enable.help")}
                    disabled={blocked}
                    note={
                        blocked ? (
                            <span className={"text-xs text-nb-gray-400"}>
                                {t("settings.birdDrop.blocked")}
                            </span>
                        ) : undefined
                    }
                />
            </SectionGroup>
            <SectionGroup title={t("settings.birdDrop.section.saving")} disabled={!enabled}>
                <div className={"flex items-start gap-3"}>
                    <div className={"min-w-0 flex-1"}>
                        <Label>{t("settings.birdDrop.saveDir.label")}</Label>
                        <HelpText>{t("settings.birdDrop.saveDir.help")}</HelpText>
                    </div>
                    <div
                        className={
                            "flex h-10.5 max-w-[45%] min-w-0 items-center gap-2 rounded-md border border-nb-gray-700 bg-nb-gray-900 px-3"
                        }
                        title={prefs.saveDir || defaultDir}
                    >
                        <FolderIcon
                            size={14}
                            aria-hidden={"true"}
                            className={"shrink-0 text-nb-gray-300"}
                        />
                        <span className={"truncate font-mono text-xs text-nb-gray-200"}>
                            {prefs.saveDir || defaultDir}
                        </span>
                    </div>
                    <Button variant={"secondary"} size={"md"} onClick={() => void chooseFolder()}>
                        {t("settings.birdDrop.saveDir.change")}
                    </Button>
                </div>
                <FancyToggleSwitch
                    value={!!prefs.askWhereToSave}
                    onChange={(v) => save({ askWhereToSave: v })}
                    label={t("settings.birdDrop.ask.label")}
                    helpText={t("settings.birdDrop.ask.help")}
                />
            </SectionGroup>
            <SectionGroup title={t("settings.birdDrop.section.receiving")} disabled={!enabled}>
                <FancyToggleSwitch
                    value={!prefs.notifyOnly}
                    onChange={(v) => save({ notifyOnly: !v })}
                    label={t("settings.birdDrop.popup.label")}
                    helpText={t("settings.birdDrop.popup.help")}
                />
            </SectionGroup>
        </>
    );
}
