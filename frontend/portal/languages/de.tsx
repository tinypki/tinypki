import type {Texts} from "./en";

export const de: Texts = {
    language: "Sprache",
    theme: {label: "Farbschema", system: "Wie im System", light: "Hell", dark: "Dunkel"},
    pageNotFound: "Seite nicht gefunden",
    toStartPage: "Zur Startseite",

    yourServices: "Ihre Dienste",
    needCertificate: "Sie benötigen ein Zertifikat",
    needCertificateHint: "Mit einem Zertifikat im Browser finden Sie hier die Dienste, die Sie nutzen können.",
    certificateRefused: "Ihr Zertifikat kann nicht verwendet werden",
    unavailable: "Diese Seite ist nicht verfügbar",
    getCertificate: "Zertifikat abholen",
    tryAgain: "Erneut versuchen",
    justInstalled: "Haben Sie Ihr Zertifikat gerade erst installiert?",
    justInstalledHint: "Starten Sie den Browser neu: Schließen Sie alle seine Fenster und öffnen Sie diese Seite noch einmal. Hilft das nicht, "
        + "versuchen Sie es in einem privaten Fenster (Inkognito). Browser merken sich, dass zuvor kein Zertifikat ausgewählt wurde.",
    certificateWorks: "Ihr Zertifikat funktioniert",
    signedInAs: (name, services) => (
        <>Sie sind als <strong>{name}</strong> angemeldet und können {services
            ? "diese Dienste nutzen." : "die Dienste nutzen, die Ihr Zertifikat akzeptieren."}</>
    ),
    continue: "Weiter",
    openPanel: "TinyPKI-Verwaltung öffnen",

    getYourCertificate: "Ihr Zertifikat abholen",
    steps: ["Prüfung", "Antrag", "Passwort", "Download"],
    orWithoutCode: "oder ohne Code",
    signInWith: (provider) => `Mit ${provider} anmelden`,
    signInAgain: (provider) => `Erneut mit ${provider} anmelden`,
    signInRequired: (provider) => `Für diese Einladung müssen Sie sich mit Ihrem ${provider}-Konto anmelden.`,
    signedInWith: (provider, name) => <>Mit {provider} angemeldet als <strong>{name}</strong></>,
    signInExpired: "Die Anmeldung hat zu lange gedauert oder wurde in einem anderen Browser begonnen. Versuchen Sie es erneut.",
    signInFailed: "Die Anmeldung ist momentan nicht möglich. Versuchen Sie es in einigen Minuten erneut.",
    noOffer: "Für dieses Konto gibt es kein Zertifikat",
    noOfferHint: (provider) => `Ihr ${provider}-Konto erfüllt die Bedingungen nicht. Wenn Sie einen Einladungscode haben, beginnen Sie von vorn und geben Sie ihn ein.`,
    useAnotherAccount: "Anderes Konto verwenden",
    startOver: "Von vorn beginnen",

    confirmEmail: (address) => <>Bestätigen Sie Ihre E-Mail-Adresse: <strong>{address}</strong></>,
    confirmPhone: (number) => <>Bestätigen Sie Ihre Telefonnummer: <strong>{number}</strong></>,
    sendEmail: "Code per E-Mail senden",
    sendSms: "Code per SMS senden",
    enterCodeSentTo: (destination) => <>Geben Sie den Code ein, der an <strong>{destination}</strong> gesendet wurde</>,
    code: "Code",
    codeLength: "Der Code hat 6 Ziffern",
    confirm: "Bestätigen",
    sendAnotherCode: "Neuen Code senden",

    invitationCode: "Einladungscode",
    invitationCodeMissing: "Geben Sie den Code ein, den Sie erhalten haben",
    invitationCodeLength: "Der Code hat 20 Buchstaben und Ziffern",
    invitationsOff: "Einladungscodes sind hier deaktiviert",
    invitationsOffSignIn: "Melden Sie sich an, um Ihr Zertifikat abzuholen.",
    invitationsOffContact: "Wenden Sie sich an den Administrator, um ein Zertifikat zu erhalten.",

    name: "Name",
    alternativeNames: "Alternative Namen",
    validity: "Gültigkeit",
    upTo: (duration) => `max. ${duration}`,
    getThisCertificate: "Dieses Zertifikat abholen",
    keyFromBrowser: "Ihr privater Schlüssel wird in diesem Browser erzeugt und verlässt dieses Gerät nie.",
    keyFromServer: "Ihr privater Schlüssel wird auf dem Server erzeugt und Ihnen zusammen mit dem Zertifikat gesendet.",
    requestCertificate: "Zertifikat anfordern",
    requestFailed: "Ihr Zertifikat konnte nicht ausgestellt werden",
    requestFailedHint: "Senden Sie die folgenden Details an den Administrator. Eventuell ist eine neue Einladung nötig.",

    passwordHint: "Ihr Zertifikat ist fertig. Dieses Passwort schützt die Datei; Sie benötigen es einmal, bei der Installation. "
        + "Kopieren Sie es in die Zwischenablage und speichern Sie es nirgendwo.",
    passwordCopied: "Ich habe das Passwort kopiert",
    passwordCheck: "Fügen Sie das Passwort ein, um zu prüfen, ob Sie es haben",
    passwordWrong: "Das ist nicht das richtige Passwort. Kopieren Sie es noch einmal.",
    checkPassword: "Passwort prüfen",
    showPasswordAgain: "Passwort noch einmal anzeigen",

    downloadHint: "Laden Sie die Datei mit Ihrem Zertifikat und dem privaten Schlüssel herunter. Sobald Sie diese Seite schließen, ist das nicht mehr möglich.",
    download: "Zertifikat herunterladen",
    downloadAgain: "Erneut herunterladen",
    installTitle: "Zertifikat installieren",
    installOn: "Wo möchten Sie es verwenden?",
    install: {
        windows: [
            "Öffnen Sie die heruntergeladene Datei bundle.p12. Der Zertifikatimport-Assistent startet.",
            "Wählen Sie „Aktueller Benutzer“ und gehen Sie ohne Änderungen weiter bis zum Passwort.",
            "Fügen Sie das Passwort ein und klicken Sie auf „Weiter“, bis „Fertig stellen“ erscheint. Windows wählt den richtigen Ort für das Zertifikat selbst.",
            "Falls Windows fragt, ob ein Zertifikat der Zertifizierungsstelle Ihrer Organisation installiert werden soll, bestätigen Sie das.",
        ],
        macos: [
            "Öffnen Sie die heruntergeladene Datei bundle.p12. Die Schlüsselbundverwaltung startet.",
            "Falls nach einem Schlüsselbund gefragt wird, wählen Sie „Anmeldung“.",
            "Fügen Sie das Passwort ein.",
            "Wenn eine Website zum ersten Mal nach dem Zertifikat fragt, verlangt macOS das Passwort Ihres Macs. Geben Sie es ein und wählen Sie „Immer erlauben“.",
        ],
        ios: [
            "Das funktioniert nur in Safari. Falls dies ein anderer Browser ist, holen Sie das Zertifikat in Safari ab; eventuell brauchen Sie dafür eine neue Einladung.",
            "Öffnen Sie die heruntergeladene Datei bundle.p12 aus den Downloads von Safari oder in der App „Dateien“.",
            "Öffnen Sie die Einstellungen und tippen Sie auf „Profil geladen“. Sie finden es auch unter Allgemein → VPN und Geräteverwaltung.",
            "Tippen Sie auf „Installieren“, geben Sie den Code Ihres Geräts ein und fügen Sie dann das Passwort ein. Dass das Profil nicht signiert ist, ist kein Problem.",
        ],
        android: [
            "Öffnen Sie die heruntergeladene Datei bundle.p12 und fügen Sie das Passwort ein.",
            "Falls nach dem Verwendungszweck gefragt wird, wählen Sie das Nutzerzertifikat für VPN und Apps. Behalten Sie den vorgeschlagenen Namen bei.",
            "Falls sich die Datei nicht öffnen lässt, suchen Sie in den Einstellungen nach „Zertifikat“, wählen Sie dort „Zertifikat installieren“ und "
            + "dieselbe Art: das Nutzerzertifikat für VPN und Apps.",
            "Öffnen Sie Websites, die das Zertifikat verlangen, mit Chrome.",
        ],
        linux: [
            "Öffnen Sie in Chrome die Adresse chrome://certificate-manager. Sie müssen sie kopieren, weil Websites nicht darauf verlinken können.",
            "Wählen Sie „Meine Zertifikate“ und importieren Sie die heruntergeladene Datei bundle.p12.",
            "Fügen Sie das Passwort ein.",
        ],
        chromeos: [
            "Öffnen Sie in Chrome die Adresse chrome://certificate-manager. Sie müssen sie kopieren, weil Websites nicht darauf verlinken können.",
            "Wählen Sie „Meine Zertifikate“ und importieren Sie die heruntergeladene Datei bundle.p12. Falls Sie sie beim Import an das Gerät binden können, wählen Sie das.",
            "Fügen Sie das Passwort ein.",
        ],
        firefox: [
            "Öffnen Sie die Einstellungen von Firefox und suchen Sie dort nach „Zertifikate“.",
            "Wählen Sie „Zertifikate anzeigen“ und dann „Ihre Zertifikate“ → „Importieren“.",
            "Wählen Sie die heruntergeladene Datei bundle.p12 und fügen Sie das Passwort ein.",
            "Das Zertifikat ist dann nur in Firefox vorhanden. Für andere Browser wählen Sie oben Ihr System.",
        ],
    },
    afterInstall: "Starten Sie danach den Browser neu: Schließen Sie alle seine Fenster. Öffnen Sie die Website und wählen Sie das Zertifikat aus, wenn der "
        + "Browser danach fragt. Fragt er nicht, versuchen Sie es in einem privaten Fenster (Inkognito).",
    checkCertificate: "Prüfen, ob es funktioniert",

    messages: {
        "Incorrect or expired redeem code.": "Der Code ist falsch oder abgelaufen.",
        "Invalid token.": "Dieser Vorgang ist nicht mehr gültig. Beginnen Sie von vorn.",
        "Too much time has passed. Start over.": "Es ist zu viel Zeit vergangen. Beginnen Sie von vorn.",
        "Failed to issue certificate due to a runtime error. Please contact administrator.":
            "Wegen eines Fehlers konnte das Zertifikat nicht ausgestellt werden. Wenden Sie sich an den Administrator.",
        "The presented client certificate is malformed or doesn't allow client authentication.":
            "Ihr Zertifikat ist beschädigt oder nicht für die Anmeldung bestimmt.",
        "The presented client certificate was not issued by this Step CA.": "Ihr Zertifikat wurde nicht von dieser Zertifizierungsstelle ausgestellt.",
        "The presented client certificate is revoked.": "Ihr Zertifikat wurde gesperrt.",
        "The presented client certificate is expired or not yet valid.": "Ihr Zertifikat ist abgelaufen oder noch nicht gültig.",
        "Too many requests. Try again in a minute.": "Zu viele Anfragen. Versuchen Sie es in einer Minute erneut.",
        "Too many users are using this page at the moment. Try again in a few seconds.":
            "Diese Seite wird gerade von zu vielen Personen genutzt. Versuchen Sie es in einigen Sekunden erneut.",
        "This feature is turned off in this installation of TinyPKI.": "Diese Funktion ist hier deaktiviert.",
        "Somebody else has a certificate or an invitation with this name. Contact the administrator.":
            "Jemand anderes hat bereits ein Zertifikat oder eine Einladung mit diesem Namen. Wenden Sie sich an den Administrator.",
        "You have the largest number of valid certificates already. Ask the administrator to revoke one you don't use.":
            "Sie haben bereits die höchste erlaubte Anzahl gültiger Zertifikate. Bitten Sie den Administrator, ein nicht mehr benutztes zu sperren.",
        "This account can't get certificates any more. Contact the administrator.":
            "Dieses Konto kann keine Zertifikate mehr erhalten. Wenden Sie sich an den Administrator.",
        "The invitation is for another account than the one you signed in with": "Die Einladung gilt für ein anderes Konto als das, mit dem Sie sich angemeldet haben",
        "Your account can't get this certificate.": "Ihr Konto kann dieses Zertifikat nicht erhalten.",
        "It took too long. Start over.": "Es hat zu lange gedauert. Beginnen Sie von vorn.",
        "Something else has to be confirmed first.": "Zuerst muss noch etwas anderes bestätigt werden.",
        "Signing in with the identity provider failed.": "Die Anmeldung beim Identitätsanbieter ist fehlgeschlagen.",
        "There is no such identity provider.": "Diesen Identitätsanbieter gibt es nicht.",
        "TinyPKI isn't configured to send these messages.": "Der Versand solcher Nachrichten ist hier nicht eingerichtet.",
        "The message with the code couldn't be sent. Try again later or contact the administrator.":
            "Die Nachricht mit dem Code konnte nicht gesendet werden. Versuchen Sie es später erneut oder wenden Sie sich an den Administrator.",
        "This code is wrong.": "Dieser Code ist falsch.",
        "This code isn't valid any more. Request a new one.": "Dieser Code ist nicht mehr gültig. Fordern Sie einen neuen an.",
        "Too many wrong codes were entered. This invitation can't be used any more: ask for a new one.":
            "Es wurden zu viele falsche Codes eingegeben. Diese Einladung ist nicht mehr nutzbar: Bitten Sie um eine neue.",
        "A code was sent a moment ago. Wait a minute before requesting another one.":
            "Gerade wurde ein Code gesendet. Warten Sie eine Minute, bevor Sie einen weiteren anfordern.",
        "Too many codes were sent today. Try again tomorrow or contact the administrator.":
            "Heute wurden zu viele Codes gesendet. Versuchen Sie es morgen erneut oder wenden Sie sich an den Administrator.",
        "Too many wrong codes were entered for this address or number today. Try again tomorrow or contact the administrator.":
            "Für diese Adresse oder Nummer wurden heute zu viele falsche Codes eingegeben. Versuchen Sie es morgen erneut oder wenden Sie sich an den Administrator.",
        "Your account's data can't be used in a certificate": "Die Daten Ihres Kontos können nicht in einem Zertifikat verwendet werden",
        "TinyPKI doesn't answer at the moment. Try again later.": "TinyPKI antwortet momentan nicht. Versuchen Sie es später erneut.",
        "The server responded with HTTP": "Der Server antwortete mit HTTP",
        "Unable to reach the server.": "Der Server ist nicht erreichbar.",
        "This browser doesn't provide the Web Crypto API (or the page wasn't opened over HTTPS).":
            "Dieser Browser kann keinen Schlüssel erzeugen (oder die Seite wurde nicht über HTTPS geöffnet). Verwenden Sie einen anderen Browser.",
        "This browser can't generate the kind of key that is required. Your invitation hasn't been used: open this page in another browser, such as a current version of Chrome.":
            "Dieser Browser kann die benötigte Art von Schlüssel nicht erzeugen. Ihre Einladung wurde nicht verbraucht: Öffnen Sie diese Seite in einem "
            + "anderen Browser, zum Beispiel in einer aktuellen Version von Chrome.",
        "Unable to load the certificate library.": "Die Zertifikatsbibliothek konnte nicht geladen werden.",
    },
};
