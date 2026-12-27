import {ConfigProvider, Select} from "antd";
import deLocale from "antd/locale/de_DE";
import enLocale from "antd/locale/en_US";
import frLocale from "antd/locale/fr_FR";
import plLocale from "antd/locale/pl_PL";
import {createContext, type ReactNode, useContext, useEffect, useMemo, useState} from "react";

import {splitDuration} from "../src/lib/duration";
import {recall, remember} from "../src/lib/storage";
import {de} from "./languages/de";
import {en, type Texts} from "./languages/en";
import {fr} from "./languages/fr";
import {pl} from "./languages/pl";
import {translateMessage} from "./messages";

/** To add a language, translate languages/en.tsx and add it here. `locale` has the texts of Ant Design's components. */
export const LANGUAGES = {
    en: {name: "English", texts: en, locale: enLocale},
    pl: {name: "Polski", texts: pl, locale: plLocale},
    de: {name: "Deutsch", texts: de, locale: deLocale},
    fr: {name: "Français", texts: fr, locale: frLocale},
} satisfies Record<string, { name: string; texts: Texts; locale: typeof enLocale }>;

export type Language = keyof typeof LANGUAGES;

const STORAGE_KEY = "tinypki-language";
const isLanguage = (value: string | null): value is Language => value !== null && Object.hasOwn(LANGUAGES, value);

/** What the user chose before, or else the first of the browser's languages that there is. */
export function chooseLanguage(chosen: string | null, preferred: readonly string[]): Language {
    return [chosen, ...preferred.map((tag) => tag.toLowerCase().split("-")[0])].find(isLanguage) ?? "en";
}

const UNITS = {s: "second", m: "minute", h: "hour", d: "day", y: "year"};

/** "90 days", with the plural forms of the language. */
export function durationText(value: string, language: Language): string {
    const split = splitDuration(value);
    return split
        ? new Intl.NumberFormat(language, {style: "unit", unit: UNITS[split.unit], unitDisplay: "long"}).format(split.amount)
        : value;
}

const LanguageContext = createContext<{ language: Language; setLanguage: (language: Language) => void }>({
    language: "en",
    setLanguage: () => undefined,
});

export function LanguageProvider({children}: { children: ReactNode }) {
    const [language, setLanguage] = useState(() => chooseLanguage(recall(STORAGE_KEY), navigator.languages));

    useEffect(() => {
        document.documentElement.lang = language;
    }, [language]);

    const context = useMemo(() => ({
        language,
        // only a choice is remembered; otherwise it follows the browser
        setLanguage: (chosen: Language) => {
            remember(STORAGE_KEY, chosen);
            setLanguage(chosen);
        },
    }), [language]);

    return (
        <LanguageContext value={context}>
            <ConfigProvider locale={LANGUAGES[language].locale}>{children}</ConfigProvider>
        </LanguageContext>
    );
}

export function useTexts() {
    const {language} = useContext(LanguageContext);
    const t: Texts = LANGUAGES[language].texts;

    return {
        t,
        duration: (value: string) => durationText(value, language),
        /** For errors and what else comes from the API in English. */
        translate: (message: string) => translateMessage(message, t.messages) ?? message,
    };
}

export function LanguageSwitch() {
    const {language, setLanguage} = useContext(LanguageContext);

    return (
        <Select<Language> size="small" aria-label={LANGUAGES[language].texts.language} value={language} onChange={setLanguage}
                          popupMatchSelectWidth={false}
                          options={Object.entries(LANGUAGES).map(([value, {name}]) =>
                              ({value: value as Language, label: <span lang={value}>{name}</span>}))}/>
    );
}
