import type {ReactNode} from "react";

import type {Message} from "../messages";
import type {Platform} from "../platform";

/** The original. Every other language has the same entries, which the compiler checks. */
export const en = {
    language: "Language",
    theme: {label: "Color theme", system: "Follow the system", light: "Light", dark: "Dark"},
    pageNotFound: "Page not found",
    toStartPage: "Go to the start page",

    // the start page
    yourServices: "Your services",
    needCertificate: "You need a certificate",
    needCertificateHint: "With a certificate in your browser, you find the services you can use here.",
    certificateRefused: "Your certificate can't be used",
    unavailable: "This page is unavailable",
    getCertificate: "Get a certificate",
    tryAgain: "Try again",
    justInstalled: "Have you just installed your certificate?",
    justInstalledHint: "Restart the browser: close all of its windows and open this page again. If that doesn't help, try a private "
        + "(incognito) window. Browsers remember that no certificate was chosen before.",
    certificateWorks: "Your certificate works",
    signedInAs: (name: string, services: number): ReactNode => (
        <>You're signed in as <strong>{name}</strong> and can use {services
            ? "these services." : "the services that accept your certificate."}</>
    ),
    continue: "Continue",
    openPanel: "Open TinyPKI's panel",

    // getting a certificate
    getYourCertificate: "Get your certificate",
    // short: the four of them share the width of a phone
    steps: ["Authentication", "Request", "Password", "Download"],
    orWithoutCode: "or, without a code",
    signInWith: (provider: string) => `Sign in with ${provider}`,
    signInAgain: (provider: string) => `Sign in with ${provider} again`,
    signInRequired: (provider: string) => `This invitation requires signing in with your ${provider} account.`,
    signedInWith: (provider: string, name: string): ReactNode => <>Signed in with {provider} as <strong>{name}</strong></>,
    signInExpired: "Signing in took too long or was started in another browser. Try again.",
    signInFailed: "Signing in isn't possible at the moment. Try again in a few minutes.",
    noOffer: "There's no certificate for this account",
    noOfferHint: (provider: string) =>
        `Your ${provider} account doesn't meet the conditions. If you have an invitation code, start over and enter it.`,
    useAnotherAccount: "Use another account",
    startOver: "Start over",

    confirmEmail: (address: string): ReactNode => <>Confirm your e-mail address: <strong>{address}</strong></>,
    confirmPhone: (number: string): ReactNode => <>Confirm your phone number: <strong>{number}</strong></>,
    sendEmail: "Send a code by e-mail",
    sendSms: "Send a code by SMS",
    enterCodeSentTo: (destination: string): ReactNode => <>Enter the code sent to <strong>{destination}</strong></>,
    code: "Code",
    codeLength: "The code has 6 digits",
    confirm: "Confirm",
    sendAnotherCode: "Send another code",

    invitationCode: "Invitation code",
    invitationCodeMissing: "Enter the code you received",
    invitationCodeLength: "The code has 20 letters and digits",
    invitationsOff: "Invitation codes are turned off here",
    invitationsOffSignIn: "Sign in to get your certificate.",
    invitationsOffContact: "Contact the administrator to get a certificate.",

    name: "Name",
    alternativeNames: "Alternative names",
    validity: "Validity",
    upTo: (duration: string) => `up to ${duration}`,
    getThisCertificate: "Get this certificate",
    keyFromBrowser: "Your private key will be generated in this browser and never leaves this device.",
    keyFromServer: "Your private key will be generated on the server and sent to you together with the certificate.",
    requestCertificate: "Request certificate",
    requestFailed: "Your certificate couldn't be obtained",
    requestFailedHint: "Send the details below to the administrator, who may need to create a new invitation.",

    passwordHint: "Your certificate is ready. This password protects its file; you'll need it once, during installation. "
        + "Copy it to the clipboard and don't store it anywhere.",
    passwordCopied: "I've copied the password",
    passwordCheck: "Paste the password to check that you have it",
    passwordWrong: "This isn't the right password. Copy it again.",
    checkPassword: "Check password",
    showPasswordAgain: "Show the password again",

    downloadHint: "Download the file with your certificate and private key. It can't be downloaded again once you close this page.",
    download: "Download certificate",
    downloadAgain: "Download again",
    installTitle: "Install the certificate",
    installOn: "Where do you want to use it?",
    /** The file is called bundle.p12. The names of buttons and menus are the ones that the system has in this language. */
    install: {
        windows: [
            "Open the downloaded file bundle.p12. The Certificate Import Wizard starts.",
            "Choose \"Current User\" and go on to the password without changing anything.",
            "Paste the password, and go on with \"Next\" until \"Finish\". Windows chooses the right place for the certificate by itself.",
            "If Windows asks whether to install a certificate of your organization's certification authority, confirm it.",
        ],
        macos: [
            "Open the downloaded file bundle.p12. Keychain Access starts.",
            "If it asks for a keychain, choose \"login\".",
            "Paste the password.",
            "When a website asks for the certificate for the first time, macOS wants the password of your Mac. Enter it and choose \"Always Allow\".",
        ],
        ios: [
            "This only works in Safari. If this is another browser, get the certificate in Safari; you may need a new invitation for that.",
            "Open the downloaded file bundle.p12 from Safari's downloads or the Files app.",
            "Open the Settings app and tap \"Profile Downloaded\". You also find it in General → VPN & Device Management.",
            "Tap \"Install\", enter the code of your device, and then paste the password. That the profile isn't signed is no problem.",
        ],
        android: [
            "Open the downloaded file bundle.p12 and paste the password.",
            "If you're asked what it's for, choose \"VPN & app user certificate\". Keep the suggested name.",
            "If the file doesn't open, search for \"certificate\" in the Settings app, and choose \"Install a certificate\" → \"VPN & app user "
            + "certificate\" there.",
            "Use Chrome to open websites with the certificate.",
        ],
        linux: [
            "Open the address chrome://certificate-manager in Chrome. You have to copy it, because websites can't link to it.",
            "Choose \"Your certificates\" and import the downloaded file bundle.p12.",
            "Paste the password.",
        ],
        chromeos: [
            "Open the address chrome://certificate-manager in Chrome. You have to copy it, because websites can't link to it.",
            "Choose \"Your certificates\" and import the downloaded file bundle.p12. If there is \"Import and Bind\", choose that.",
            "Paste the password.",
        ],
        firefox: [
            "Open Firefox's settings and search for \"certificates\" there.",
            "Choose \"View Certificates\", and then \"Your Certificates\" → \"Import\".",
            "Choose the downloaded file bundle.p12 and paste the password.",
            "The certificate is only in Firefox then. For other browsers, follow the instructions for your system.",
        ],
    } as Record<Platform, string[]>,
    afterInstall: "Then restart the browser: close all of its windows. Open the website and choose the certificate when the browser asks for it. "
        + "If it doesn't ask, try a private (incognito) window.",
    checkCertificate: "Check whether it works",

    /** null: they are English already */
    messages: null as Record<Message, string> | null,
};

export type Texts = typeof en;
