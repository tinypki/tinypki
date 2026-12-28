/**
 * What the API, and the code shared with the panel, say in English and the portal translates. A message that isn't here is shown
 * as it is. One that goes on after a text from here, for example with a name, keeps the rest of it.
 *
 * tests/static/test_portal_messages.py checks that they are still said like this.
 */
export const MESSAGES = [
    // webapp/app/internal/exc.py
    "Incorrect or expired redeem code.",
    "Invalid token.",
    "Too much time has passed. Start over.",
    "Failed to issue certificate due to a runtime error. Please contact administrator.",
    "The presented client certificate is malformed or doesn't allow client authentication.",
    "The presented client certificate was not issued by this Step CA.",
    "The presented client certificate is revoked.",
    "The presented client certificate is expired or not yet valid.",
    "Too many requests. Try again in a minute.",
    "Too many users are using this page at the moment. Try again in a few seconds.",
    "This feature is turned off in this installation of TinyPKI.",
    "Somebody else has a certificate or an invitation with this name. Contact the administrator.",
    "You have the largest number of valid certificates already. Ask the administrator to revoke one you don't use.",
    "This account can't get certificates any more. Contact the administrator.",
    "The invitation is for another account than the one you signed in with",
    "Your account can't get this certificate.",
    "It took too long. Start over.",
    "Something else has to be confirmed first.",
    "Signing in with the identity provider failed.",
    "There is no such identity provider.",
    "TinyPKI isn't configured to send these messages.",
    "The message with the code couldn't be sent. Try again later or contact the administrator.",
    "This code is wrong.",
    "This code isn't valid any more. Request a new one.",
    "Too many wrong codes were entered. This invitation can't be used any more: ask for a new one.",
    "A code was sent a moment ago. Wait a minute before requesting another one.",
    "Too many codes were sent today. Try again tomorrow or contact the administrator.",
    "Too many wrong codes were entered for this address or number today. Try again tomorrow or contact the administrator.",
    // webapp/app/internal/self_service.py
    "Your account's data can't be used in a certificate",
    // dmz/server.go
    "TinyPKI doesn't answer at the moment. Try again later.",
    // src/api/client.ts
    "The server responded with HTTP",
    "Unable to reach the server.",
    // src/lib/redeem.ts
    "This browser doesn't provide the Web Crypto API (or the page wasn't opened over HTTPS).",
    "This browser can't generate the kind of key that is required. Your invitation hasn't been used: open this page in another browser, "
    + "such as a current version of Chrome.",
    "Unable to load the certificate library.",
] as const;

export type Message = typeof MESSAGES[number];

/** The translation of a message, or null if there is none. */
export function translateMessage(message: string, translations: Record<Message, string> | null): string | null {
    const known = MESSAGES.find((text) => message.startsWith(text));
    return known ? (translations?.[known] ?? known) + message.slice(known.length) : null;
}
