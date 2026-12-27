import {describe, expect, it} from "vitest";

import {chooseLanguage, durationText, LANGUAGES} from "./language";
import {MESSAGES, translateMessage} from "./messages";
import {detectPlatform, PLATFORMS} from "./platform";

describe("language", () => {
    it("is the one chosen before, or the first of the browser's that there is", () => {
        expect(chooseLanguage(null, ["pl-PL", "en"])).toBe("pl");
        expect(chooseLanguage(null, ["it", "de-AT", "en"])).toBe("de");
        expect(chooseLanguage("fr", ["pl"])).toBe("fr");
        expect(chooseLanguage("toString", ["it"])).toBe("en");
    });

    it("has the right plural forms", () => {
        expect(["24h", "1y", "2y", "5y", "?"].map((d) => durationText(d, "pl"))).toEqual(["24 godziny", "1 rok", "2 lata", "5 lat", "?"]);
        expect(durationText("2160h", "de")).toBe("90 Tage");
        expect(durationText("2160h", "en")).toBe("90 days");
    });
});

describe.each(Object.entries(LANGUAGES))("%s", (_, {texts}) => {
    it("has instructions for every system", () => {
        for (const platform of PLATFORMS) {
            expect(texts.install[platform].join(" "), platform).toMatch(platform === "ios" ? /Safari.*bundle\.p12/ : /bundle\.p12/);
        }
        // the page makes it copyable
        for (const platform of ["linux", "chromeos"] as const) {
            expect(texts.install[platform][0]).toContain("chrome://certificate-manager");
        }
        expect(texts.steps).toHaveLength(4);
    });
});

describe("messages", () => {
    it("are translated, with what follows them", () => {
        const {messages} = LANGUAGES.de.texts;
        expect(translateMessage("This code is wrong.", messages)).toBe("Dieser Code ist falsch.");
        expect(translateMessage("The invitation is for another account than the one you signed in with: ann.", messages)).toMatch(/haben: ann\.$/);
        expect(translateMessage("This code is wrong.", null)).toBe("This code is wrong.");
        expect(translateMessage("Something new.", messages)).toBeNull();
    });

    it("aren't hidden by others that begin in the same way", () => {
        for (const text of MESSAGES) {
            expect(MESSAGES.filter((other) => text.startsWith(other))).toEqual([text]);
        }
    });
});

it.each([
    ["Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36 Edg/143.0.0.0", 10, "windows"],
    ["Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:146.0) Gecko/20100101 Firefox/146.0", 0, "firefox"],
    ["Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Safari/605.1.15", 0, "macos"],
    // an iPad
    ["Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Safari/605.1.15", 5, "ios"],
    ["Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) FxiOS/146.0 Mobile/15E148 Safari/605.1.15", 5, "ios"],
    ["Mozilla/5.0 (Android 16; Mobile; rv:146.0) Gecko/146.0 Firefox/146.0", 5, "android"],
    ["Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36", 0, "linux"],
    ["Mozilla/5.0 (X11; CrOS x86_64 14541.0.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36", 0, "chromeos"],
])("recognizes %s", (userAgent, maxTouchPoints, expected) => {
    expect(detectPlatform({userAgent, maxTouchPoints})).toBe(expected);
});
