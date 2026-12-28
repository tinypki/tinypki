import type {Texts} from "./en";

export const pl: Texts = {
    language: "Język",
    theme: {label: "Kolory", system: "Jak w systemie", light: "Jasne", dark: "Ciemne"},
    pageNotFound: "Nie ma takiej strony",
    toStartPage: "Przejdź do strony głównej",

    yourServices: "Twoje usługi",
    needCertificate: "Potrzebujesz certyfikatu",
    needCertificateHint: "Gdy przeglądarka ma certyfikat, znajdziesz tu usługi, z których możesz korzystać.",
    certificateRefused: "Nie można użyć Twojego certyfikatu",
    unavailable: "Strona jest niedostępna",
    getCertificate: "Odbierz certyfikat",
    tryAgain: "Spróbuj ponownie",
    justInstalled: "Certyfikat został właśnie zainstalowany?",
    justInstalledHint: "Uruchom przeglądarkę ponownie: zamknij wszystkie jej okna i otwórz tę stronę jeszcze raz. Jeśli to nie pomoże, spróbuj "
        + "w oknie prywatnym (incognito). Przeglądarki pamiętają, że wcześniej nie wybrano certyfikatu.",
    certificateWorks: "Twój certyfikat działa",
    signedInAs: (name, services) => (
        <>Korzystasz z certyfikatu <strong>{name}</strong>. Masz dostęp do {services
            ? "tych usług:" : "usług, które przyjmują Twój certyfikat."}</>
    ),
    continue: "Dalej",
    openPanel: "Otwórz panel TinyPKI",

    getYourCertificate: "Odbierz swój certyfikat",
    steps: ["Weryfikacja", "Wniosek", "Hasło", "Pobranie"],
    orWithoutCode: "albo bez kodu",
    signInWith: (provider) => `Zaloguj się przez ${provider}`,
    signInAgain: (provider) => `Zaloguj się ponownie przez ${provider}`,
    signInRequired: (provider) => `To zaproszenie wymaga zalogowania się na konto ${provider}.`,
    signedInWith: (provider, name) => <>Konto {provider}: <strong>{name}</strong></>,
    signInExpired: "Logowanie trwało zbyt długo albo zaczęło się w innej przeglądarce. Spróbuj ponownie.",
    signInFailed: "Logowanie jest w tej chwili niemożliwe. Spróbuj ponownie za kilka minut.",
    noOffer: "Dla tego konta nie ma certyfikatu",
    noOfferHint: (provider) => `Twoje konto ${provider} nie spełnia warunków. Jeśli masz kod zaproszenia, zacznij od nowa i wpisz go.`,
    useAnotherAccount: "Użyj innego konta",
    startOver: "Zacznij od nowa",

    confirmEmail: (address) => <>Potwierdź swój adres e-mail: <strong>{address}</strong></>,
    confirmPhone: (number) => <>Potwierdź swój numer telefonu: <strong>{number}</strong></>,
    sendEmail: "Wyślij kod e-mailem",
    sendSms: "Wyślij kod SMS-em",
    enterCodeSentTo: (destination) => <>Wpisz kod wysłany na <strong>{destination}</strong></>,
    code: "Kod",
    codeLength: "Kod ma 6 cyfr",
    confirm: "Potwierdź",
    sendAnotherCode: "Wyślij inny kod",

    invitationCode: "Kod zaproszenia",
    invitationCodeMissing: "Wpisz otrzymany kod",
    invitationCodeLength: "Kod ma 20 liter i cyfr",
    invitationsOff: "Kody zaproszeń są tutaj wyłączone",
    invitationsOffSignIn: "Zaloguj się, aby odebrać certyfikat.",
    invitationsOffContact: "Aby otrzymać certyfikat, skontaktuj się z administratorem.",

    name: "Nazwa",
    alternativeNames: "Nazwy alternatywne",
    validity: "Ważność",
    upTo: (duration) => `maks. ${duration}`,
    getThisCertificate: "Odbierz ten certyfikat",
    keyFromBrowser: "Twój klucz prywatny powstanie w tej przeglądarce i nigdy nie opuści tego urządzenia.",
    keyFromServer: "Twój klucz prywatny powstanie na serwerze i otrzymasz go razem z certyfikatem.",
    requestCertificate: "Poproś o certyfikat",
    requestFailed: "Nie udało się uzyskać certyfikatu",
    requestFailedHint: "Prześlij poniższe szczegóły administratorowi. Być może potrzebne będzie nowe zaproszenie.",

    passwordHint: "Twój certyfikat jest gotowy. To hasło chroni jego plik; będzie potrzebne raz, podczas instalacji. "
        + "Skopiuj je do schowka i nigdzie nie zapisuj.",
    passwordCopied: "Hasło skopiowane",
    passwordCheck: "Wklej hasło, aby sprawdzić, czy na pewno je masz",
    passwordWrong: "To nie jest właściwe hasło. Skopiuj je jeszcze raz.",
    checkPassword: "Sprawdź hasło",
    showPasswordAgain: "Pokaż hasło ponownie",

    downloadHint: "Pobierz plik ze swoim certyfikatem i kluczem prywatnym. Po zamknięciu tej strony nie będzie można pobrać go ponownie.",
    download: "Pobierz certyfikat",
    downloadAgain: "Pobierz ponownie",
    installTitle: "Zainstaluj certyfikat",
    installOn: "Gdzie chcesz go używać?",
    install: {
        windows: [
            "Otwórz pobrany plik bundle.p12. Uruchomi się Kreator importu certyfikatów.",
            "Wybierz „Bieżący użytkownik” i przejdź dalej aż do hasła, niczego nie zmieniając.",
            "Wklej hasło i klikaj „Dalej”, aż pojawi się „Zakończ”. Windows sam wybierze właściwe miejsce dla certyfikatu.",
            "Jeśli Windows zapyta, czy zainstalować certyfikat urzędu certyfikacji Twojej organizacji, potwierdź.",
        ],
        macos: [
            "Otwórz pobrany plik bundle.p12. Uruchomi się aplikacja Dostęp do pęku kluczy (Keychain Access).",
            "Jeśli zapyta o pęk kluczy, wybierz „login”.",
            "Wklej hasło.",
            "Gdy strona po raz pierwszy poprosi o certyfikat, macOS zapyta o hasło do Twojego Maca. Wpisz je i wybierz „Zawsze pozwalaj”.",
        ],
        ios: [
            "To działa tylko w Safari. Jeśli to inna przeglądarka, odbierz certyfikat w Safari; może być do tego potrzebne nowe zaproszenie.",
            "Otwórz pobrany plik bundle.p12 z listy pobranych rzeczy w Safari albo w aplikacji Pliki.",
            "Otwórz Ustawienia i stuknij informację o pobranym profilu. Znajdziesz go też w Ogólne → VPN i zarządzanie urządzeniem.",
            "Stuknij „Instaluj”, wpisz kod urządzenia, a potem wklej hasło. To, że profil nie jest podpisany, nie jest problemem.",
        ],
        android: [
            "Otwórz pobrany plik bundle.p12 i wklej hasło.",
            "Jeśli pojawi się pytanie o przeznaczenie, wybierz certyfikat użytkownika sieci VPN i aplikacji. Zostaw proponowaną nazwę.",
            "Jeśli plik się nie otwiera, wyszukaj w Ustawieniach „certyfikat”, wybierz instalację certyfikatu i ten sam rodzaj: certyfikat "
            + "użytkownika sieci VPN i aplikacji.",
            "Strony wymagające certyfikatu otwieraj w Chrome.",
        ],
        linux: [
            "Otwórz w Chrome adres chrome://certificate-manager. Trzeba go skopiować, bo strony nie mogą do niego odsyłać.",
            "Wybierz „Twoje certyfikaty” i zaimportuj pobrany plik bundle.p12.",
            "Wklej hasło.",
        ],
        chromeos: [
            "Otwórz w Chrome adres chrome://certificate-manager. Trzeba go skopiować, bo strony nie mogą do niego odsyłać.",
            "Wybierz „Twoje certyfikaty” i zaimportuj pobrany plik bundle.p12. Jeśli jest możliwość importu z powiązaniem z urządzeniem, wybierz ją.",
            "Wklej hasło.",
        ],
        firefox: [
            "Otwórz ustawienia Firefoksa i wyszukaj w nich „certyfikaty”.",
            "Wybierz „Wyświetl certyfikaty”, a potem „Użytkownik” → „Importuj”.",
            "Wskaż pobrany plik bundle.p12 i wklej hasło.",
            "Certyfikat będzie wtedy tylko w Firefoksie. Aby używać go w innych przeglądarkach, wybierz powyżej swój system.",
        ],
    },
    afterInstall: "Następnie uruchom przeglądarkę ponownie: zamknij wszystkie jej okna. Otwórz stronę i wybierz certyfikat, gdy przeglądarka o niego "
        + "zapyta. Jeśli nie zapyta, spróbuj w oknie prywatnym (incognito).",
    checkCertificate: "Sprawdź, czy działa",

    messages: {
        "Incorrect or expired redeem code.": "Kod jest nieprawidłowy albo stracił ważność.",
        "Invalid token.": "Ta operacja nie jest już ważna. Zacznij od nowa.",
        "Too much time has passed. Start over.": "Minęło zbyt dużo czasu. Zacznij od nowa.",
        "Failed to issue certificate due to a runtime error. Please contact administrator.":
            "Z powodu błędu nie udało się wystawić certyfikatu. Skontaktuj się z administratorem.",
        "The presented client certificate is malformed or doesn't allow client authentication.":
            "Twój certyfikat jest uszkodzony albo nie służy do logowania.",
        "The presented client certificate was not issued by this Step CA.": "Twój certyfikat nie został wystawiony przez ten urząd certyfikacji.",
        "The presented client certificate is revoked.": "Twój certyfikat został unieważniony.",
        "The presented client certificate is expired or not yet valid.": "Twój certyfikat wygasł albo nie jest jeszcze ważny.",
        "Too many requests. Try again in a minute.": "Zbyt wiele prób. Spróbuj ponownie za minutę.",
        "Too many users are using this page at the moment. Try again in a few seconds.":
            "Z tej strony korzysta teraz zbyt wiele osób. Spróbuj ponownie za kilka sekund.",
        "This feature is turned off in this installation of TinyPKI.": "Ta funkcja jest tutaj wyłączona.",
        "Somebody else has a certificate or an invitation with this name. Contact the administrator.":
            "Ktoś inny ma już certyfikat albo zaproszenie z tą nazwą. Skontaktuj się z administratorem.",
        "You have the largest number of valid certificates already. Ask the administrator to revoke one you don't use.":
            "Masz już największą dozwoloną liczbę ważnych certyfikatów. Poproś administratora o unieważnienie nieużywanego.",
        "This account can't get certificates any more. Contact the administrator.":
            "To konto nie może już otrzymywać certyfikatów. Skontaktuj się z administratorem.",
        "The invitation is for another account than the one you signed in with": "Zaproszenie jest dla innego konta niż użyte do logowania",
        "Your account can't get this certificate.": "Twoje konto nie może otrzymać tego certyfikatu.",
        "It took too long. Start over.": "Trwało to zbyt długo. Zacznij od nowa.",
        "Something else has to be confirmed first.": "Najpierw trzeba potwierdzić coś jeszcze.",
        "Signing in with the identity provider failed.": "Logowanie u dostawcy tożsamości się nie powiodło.",
        "There is no such identity provider.": "Nie ma takiego dostawcy tożsamości.",
        "TinyPKI isn't configured to send these messages.": "Wysyłanie takich wiadomości nie jest tutaj skonfigurowane.",
        "The message with the code couldn't be sent. Try again later or contact the administrator.":
            "Nie udało się wysłać wiadomości z kodem. Spróbuj później albo skontaktuj się z administratorem.",
        "This code is wrong.": "Ten kod jest nieprawidłowy.",
        "This code isn't valid any more. Request a new one.": "Ten kod stracił ważność. Poproś o nowy.",
        "Too many wrong codes were entered. This invitation can't be used any more: ask for a new one.":
            "Zbyt wiele razy wpisano błędny kod. Tego zaproszenia nie można już użyć: poproś o nowe.",
        "A code was sent a moment ago. Wait a minute before requesting another one.":
            "Kod został wysłany przed chwilą. Odczekaj minutę, zanim poprosisz o następny.",
        "Too many codes were sent today. Try again tomorrow or contact the administrator.":
            "Wysłano dziś zbyt wiele kodów. Spróbuj jutro albo skontaktuj się z administratorem.",
        "Too many wrong codes were entered for this address or number today. Try again tomorrow or contact the administrator.":
            "Wpisano dziś zbyt wiele błędnych kodów dla tego adresu lub numeru. Spróbuj jutro albo skontaktuj się z administratorem.",
        "Your account's data can't be used in a certificate": "Danych Twojego konta nie można użyć w certyfikacie",
        "TinyPKI doesn't answer at the moment. Try again later.": "TinyPKI w tej chwili nie odpowiada. Spróbuj ponownie później.",
        "The server responded with HTTP": "Serwer odpowiedział błędem HTTP",
        "Unable to reach the server.": "Nie można połączyć się z serwerem.",
        "This browser doesn't provide the Web Crypto API (or the page wasn't opened over HTTPS).":
            "Ta przeglądarka nie potrafi utworzyć klucza (albo strona nie została otwarta przez HTTPS). Użyj innej przeglądarki.",
        "This browser can't generate the kind of key that is required. Your invitation hasn't been used: open this page in another browser, such as a current version of Chrome.":
            "Ta przeglądarka nie potrafi utworzyć klucza wymaganego rodzaju. Zaproszenie nie zostało wykorzystane: otwórz tę stronę w innej "
            + "przeglądarce, na przykład w aktualnej wersji Chrome.",
        "Unable to load the certificate library.": "Nie udało się wczytać biblioteki do obsługi certyfikatów.",
    },
};
