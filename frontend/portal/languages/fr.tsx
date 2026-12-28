import type {Texts} from "./en";

export const fr: Texts = {
    language: "Langue",
    theme: {label: "Couleurs", system: "Comme le système", light: "Clair", dark: "Sombre"},
    pageNotFound: "Page introuvable",
    toStartPage: "Aller à la page d'accueil",

    yourServices: "Vos services",
    needCertificate: "Il vous faut un certificat",
    needCertificateHint: "Avec un certificat dans votre navigateur, vous trouverez ici les services que vous pouvez utiliser.",
    certificateRefused: "Votre certificat ne peut pas être utilisé",
    unavailable: "Cette page n'est pas disponible",
    getCertificate: "Obtenir un certificat",
    tryAgain: "Réessayer",
    justInstalled: "Vous venez d'installer votre certificat ?",
    justInstalledHint: "Redémarrez le navigateur : fermez toutes ses fenêtres et ouvrez de nouveau cette page. Si cela ne suffit pas, essayez une "
        + "fenêtre de navigation privée. Les navigateurs retiennent qu'aucun certificat n'a été choisi auparavant.",
    certificateWorks: "Votre certificat fonctionne",
    signedInAs: (name, services) => (
        <>Vous utilisez le certificat <strong>{name}</strong> et avez accès {services
            ? "à ces services." : "aux services qui acceptent votre certificat."}</>
    ),
    continue: "Continuer",
    openPanel: "Ouvrir l'administration de TinyPKI",

    getYourCertificate: "Obtenir votre certificat",
    steps: ["Vérification", "Demande", "Mot de passe", "Fichier"],
    orWithoutCode: "ou sans code",
    signInWith: (provider) => `Se connecter avec ${provider}`,
    signInAgain: (provider) => `Se reconnecter avec ${provider}`,
    signInRequired: (provider) => `Pour utiliser cette invitation, connectez-vous avec votre compte ${provider}.`,
    signedInWith: (provider, name) => <>Compte {provider} : <strong>{name}</strong></>,
    signInExpired: "La connexion a pris trop de temps ou a commencé dans un autre navigateur. Réessayez.",
    signInFailed: "La connexion est impossible pour le moment. Réessayez dans quelques minutes.",
    noOffer: "Il n'y a pas de certificat pour ce compte",
    noOfferHint: (provider) => `Votre compte ${provider} ne remplit pas les conditions. Si vous avez un code d'invitation, recommencez et saisissez-le.`,
    useAnotherAccount: "Utiliser un autre compte",
    startOver: "Recommencer",

    confirmEmail: (address) => <>Confirmez votre adresse e-mail : <strong>{address}</strong></>,
    confirmPhone: (number) => <>Confirmez votre numéro de téléphone : <strong>{number}</strong></>,
    sendEmail: "Envoyer un code par e-mail",
    sendSms: "Envoyer un code par SMS",
    enterCodeSentTo: (destination) => <>Saisissez le code envoyé à <strong>{destination}</strong></>,
    code: "Code",
    codeLength: "Le code comporte 6 chiffres",
    confirm: "Confirmer",
    sendAnotherCode: "Envoyer un autre code",

    invitationCode: "Code d'invitation",
    invitationCodeMissing: "Saisissez le code que vous avez reçu",
    invitationCodeLength: "Le code comporte 20 lettres et chiffres",
    invitationsOff: "Les codes d'invitation sont désactivés ici",
    invitationsOffSignIn: "Connectez-vous pour obtenir votre certificat.",
    invitationsOffContact: "Contactez l'administrateur pour obtenir un certificat.",

    name: "Nom",
    alternativeNames: "Autres noms",
    validity: "Validité",
    upTo: (duration) => `${duration} au maximum`,
    getThisCertificate: "Obtenir ce certificat",
    keyFromBrowser: "Votre clé privée sera créée dans ce navigateur et ne quittera jamais cet appareil.",
    keyFromServer: "Votre clé privée sera créée sur le serveur et vous sera envoyée avec le certificat.",
    requestCertificate: "Demander le certificat",
    requestFailed: "Votre certificat n'a pas pu être obtenu",
    requestFailedHint: "Envoyez les détails ci-dessous à l'administrateur. Une nouvelle invitation sera peut-être nécessaire.",

    passwordHint: "Votre certificat est prêt. Ce mot de passe protège son fichier ; vous en aurez besoin une seule fois, pendant l'installation. "
        + "Copiez-le dans le presse-papiers et ne l'enregistrez nulle part.",
    passwordCopied: "J'ai copié le mot de passe",
    passwordCheck: "Collez le mot de passe pour vérifier que vous l'avez",
    passwordWrong: "Ce n'est pas le bon mot de passe. Copiez-le de nouveau.",
    checkPassword: "Vérifier le mot de passe",
    showPasswordAgain: "Afficher de nouveau le mot de passe",

    downloadHint: "Téléchargez le fichier contenant votre certificat et votre clé privée. Une fois cette page fermée, ce ne sera plus possible.",
    download: "Télécharger le certificat",
    downloadAgain: "Télécharger de nouveau",
    installTitle: "Installer le certificat",
    installOn: "Où voulez-vous l'utiliser ?",
    install: {
        windows: [
            "Ouvrez le fichier téléchargé bundle.p12. L'Assistant Importation du certificat démarre.",
            "Choisissez « Utilisateur actuel » et continuez jusqu'au mot de passe sans rien modifier.",
            "Collez le mot de passe et cliquez sur « Suivant » jusqu'à « Terminer ». Windows choisit lui-même le bon emplacement pour le certificat.",
            "Si Windows demande s'il faut installer un certificat de l'autorité de certification de votre organisation, confirmez.",
        ],
        macos: [
            "Ouvrez le fichier téléchargé bundle.p12. L'app Trousseaux d'accès démarre.",
            "Si elle demande un trousseau, choisissez « session ».",
            "Collez le mot de passe.",
            "Lorsqu'un site demande le certificat pour la première fois, macOS demande le mot de passe de votre Mac. Saisissez-le et choisissez « Toujours autoriser ».",
        ],
        ios: [
            "Cela ne fonctionne que dans Safari. Si vous utilisez un autre navigateur, obtenez le certificat dans Safari ; il vous faudra peut-être une nouvelle invitation.",
            "Ouvrez le fichier téléchargé bundle.p12 depuis les téléchargements de Safari ou l'app Fichiers.",
            "Ouvrez les Réglages et touchez « Profil téléchargé ». Vous le trouverez aussi dans Général → VPN et gestion de l'appareil.",
            "Touchez « Installer », saisissez le code de votre appareil, puis collez le mot de passe. Le fait que le profil ne soit pas signé n'est pas un problème.",
        ],
        android: [
            "Ouvrez le fichier téléchargé bundle.p12 et collez le mot de passe.",
            "Si l'on vous demande à quoi il sert, choisissez le certificat utilisateur pour VPN et applications. Gardez le nom proposé.",
            "Si le fichier ne s'ouvre pas, cherchez « certificat » dans les Paramètres, choisissez d'installer un certificat, puis le même type : "
            + "certificat utilisateur pour VPN et applications.",
            "Ouvrez avec Chrome les sites qui demandent le certificat.",
        ],
        linux: [
            "Ouvrez dans Chrome l'adresse chrome://certificate-manager. Il faut la copier, car les sites ne peuvent pas y renvoyer par un lien.",
            "Choisissez « Vos certificats » et importez le fichier téléchargé bundle.p12.",
            "Collez le mot de passe.",
        ],
        chromeos: [
            "Ouvrez dans Chrome l'adresse chrome://certificate-manager. Il faut la copier, car les sites ne peuvent pas y renvoyer par un lien.",
            "Choisissez « Vos certificats » et importez le fichier téléchargé bundle.p12. Si vous pouvez l'associer à l'appareil lors de l'importation, choisissez cette option.",
            "Collez le mot de passe.",
        ],
        firefox: [
            "Ouvrez les paramètres de Firefox et cherchez-y « certificats ».",
            "Choisissez « Afficher les certificats », puis « Vos certificats » → « Importer ».",
            "Sélectionnez le fichier téléchargé bundle.p12 et collez le mot de passe.",
            "Le certificat se trouve alors uniquement dans Firefox. Pour d'autres navigateurs, choisissez votre système ci-dessus.",
        ],
    },
    afterInstall: "Redémarrez ensuite le navigateur : fermez toutes ses fenêtres. Ouvrez le site et choisissez le certificat lorsque le navigateur le demande. "
        + "S'il ne le demande pas, essayez une fenêtre de navigation privée.",
    checkCertificate: "Vérifier qu'il fonctionne",

    messages: {
        "Incorrect or expired redeem code.": "Le code est incorrect ou a expiré.",
        "Invalid token.": "Cette opération n'est plus valable. Recommencez.",
        "Too much time has passed. Start over.": "Trop de temps s'est écoulé. Recommencez.",
        "Failed to issue certificate due to a runtime error. Please contact administrator.":
            "Une erreur a empêché l'émission du certificat. Contactez l'administrateur.",
        "The presented client certificate is malformed or doesn't allow client authentication.":
            "Votre certificat est endommagé ou ne permet pas de se connecter.",
        "The presented client certificate was not issued by this Step CA.": "Votre certificat n'a pas été émis par cette autorité de certification.",
        "The presented client certificate is revoked.": "Votre certificat a été révoqué.",
        "The presented client certificate is expired or not yet valid.": "Votre certificat a expiré ou n'est pas encore valable.",
        "Too many requests. Try again in a minute.": "Trop de tentatives. Réessayez dans une minute.",
        "Too many users are using this page at the moment. Try again in a few seconds.":
            "Trop de personnes utilisent cette page en ce moment. Réessayez dans quelques secondes.",
        "This feature is turned off in this installation of TinyPKI.": "Cette fonction est désactivée ici.",
        "Somebody else has a certificate or an invitation with this name. Contact the administrator.":
            "Quelqu'un d'autre a déjà un certificat ou une invitation à ce nom. Contactez l'administrateur.",
        "You have the largest number of valid certificates already. Ask the administrator to revoke one you don't use.":
            "Vous avez déjà le nombre maximal de certificats valables. Demandez à l'administrateur d'en révoquer un que vous n'utilisez pas.",
        "This account can't get certificates any more. Contact the administrator.":
            "Ce compte ne peut plus obtenir de certificats. Contactez l'administrateur.",
        "The invitation is for another account than the one you signed in with": "L'invitation est destinée à un autre compte que celui utilisé pour la connexion",
        "Your account can't get this certificate.": "Votre compte ne peut pas obtenir ce certificat.",
        "It took too long. Start over.": "Cela a pris trop de temps. Recommencez.",
        "Something else has to be confirmed first.": "Il faut d'abord confirmer autre chose.",
        "Signing in with the identity provider failed.": "La connexion auprès du fournisseur d'identité a échoué.",
        "There is no such identity provider.": "Ce fournisseur d'identité n'existe pas.",
        "TinyPKI isn't configured to send these messages.": "L'envoi de ces messages n'est pas configuré ici.",
        "The message with the code couldn't be sent. Try again later or contact the administrator.":
            "Le message contenant le code n'a pas pu être envoyé. Réessayez plus tard ou contactez l'administrateur.",
        "This code is wrong.": "Ce code est incorrect.",
        "This code isn't valid any more. Request a new one.": "Ce code n'est plus valable. Demandez-en un nouveau.",
        "Too many wrong codes were entered. This invitation can't be used any more: ask for a new one.":
            "Trop de codes incorrects ont été saisis. Cette invitation n'est plus utilisable : demandez-en une nouvelle.",
        "A code was sent a moment ago. Wait a minute before requesting another one.":
            "Un code vient d'être envoyé. Attendez une minute avant d'en demander un autre.",
        "Too many codes were sent today. Try again tomorrow or contact the administrator.":
            "Trop de codes ont été envoyés aujourd'hui. Réessayez demain ou contactez l'administrateur.",
        "Too many wrong codes were entered for this address or number today. Try again tomorrow or contact the administrator.":
            "Trop de codes erronés ont été saisis aujourd'hui pour cette adresse ou ce numéro. Réessayez demain ou contactez l'administrateur.",
        "Your account's data can't be used in a certificate": "Les données de votre compte ne peuvent pas être utilisées dans un certificat",
        "TinyPKI doesn't answer at the moment. Try again later.": "TinyPKI ne répond pas pour le moment. Réessayez plus tard.",
        "The server responded with HTTP": "Le serveur a répondu par une erreur HTTP",
        "Unable to reach the server.": "Impossible de joindre le serveur.",
        "This browser doesn't provide the Web Crypto API (or the page wasn't opened over HTTPS).":
            "Ce navigateur ne peut pas créer de clé (ou la page n'a pas été ouverte en HTTPS). Utilisez un autre navigateur.",
        "This browser can't generate the kind of key that is required. Your invitation hasn't been used: open this page in another browser, such as a current version of Chrome.":
            "Ce navigateur ne peut pas créer le type de clé requis. Votre invitation n'a pas été utilisée : ouvrez cette page dans un autre navigateur, "
            + "par exemple une version récente de Chrome.",
        "Unable to load the certificate library.": "Impossible de charger la bibliothèque de certificats.",
    },
};
