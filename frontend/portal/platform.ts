/** Where a certificate is installed: the operating system, or Firefox, which has a store of its own on computers. */
export const PLATFORMS = ["windows", "macos", "ios", "android", "linux", "chromeos", "firefox"] as const;

export type Platform = typeof PLATFORMS[number];

/** Not translated: these are names. */
export const PLATFORM_NAMES: Record<Platform, string> = {
    windows: "Windows", macos: "macOS", ios: "iPhone, iPad", android: "Android", linux: "Linux (Chrome, Chromium)",
    chromeos: "ChromeOS", firefox: "Firefox (Windows, macOS, Linux)",
};

/** A guess, which the user can correct. */
export function detectPlatform({userAgent, maxTouchPoints}: Pick<Navigator, "userAgent" | "maxTouchPoints">): Platform {
    // browsers on phones use the system's certificates, Firefox too. An iPad says that it's a Mac, but no Mac has a touchscreen
    if (/iPhone|iPad|iPod/.test(userAgent) || (/Macintosh/.test(userAgent) && maxTouchPoints > 1)) {
        return "ios";
    }
    if (/Android/.test(userAgent)) {
        return "android";
    }
    if (/Firefox\//.test(userAgent)) {
        return "firefox";
    }
    if (/CrOS/.test(userAgent)) {
        return "chromeos";
    }
    if (/Macintosh/.test(userAgent)) {
        return "macos";
    }

    return /Linux|X11/.test(userAgent) ? "linux" : "windows";
}
