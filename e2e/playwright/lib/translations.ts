// The table the phone-width translation checks walk (lib/translations-walk.ts, run by
// tests/accessibility/translations.spec.ts and translations.system.ts): a row for each language they
// check, holding its tag, the direction it is read in, a regional tag that reaches it, and the
// wording the walk expects, written out as the language's readers see it.
// Nothing here is read from the catalogs or the email definitions, so a changed translation fails
// the walk until its row says the new wording.
import type { Page } from "@playwright/test";
import { expect } from "@playwright/test";

// A tag's language subtag: "pt" for "pt-BR", and the tag itself for "de".
type LanguageOf<Tag extends string> = Tag extends `${infer Language}-${string}` ? Language : Tag;

export type Translation<Tag extends string = string> = {
  // The language's English name, which titles its tests.
  name: string;
  // The catalog's tag, the page's <html lang> and the ui_locales the walk asks for.
  tag: Tag;
  // The direction its pages and emails are read in: the page's and the email's <html dir>.
  dir: "ltr" | "rtl";
  // A regional tag that reaches the catalog: the browser's Accept-Language and locale.
  regionalTag: `${LanguageOf<NoInfer<Tag>>}-${string}`;
  // The regional tag's entry in a user's Language and region list: what is typed, and the option.
  region: { typed: string; option: RegExp };
  // The console pages, with a client, a group, a resource and a user of the test's own.
  console: {
    attributeValue: string;
    // Appended to the client's identifier to open the confirmation dialog of a rename.
    renamedSuffix: string;
    cancel: string;
    // 5400 seconds, as the token lifetime's hint formats it.
    tokenLifetime: string;
    wholeSecondsRefusal: string;
    deleteResource: string;
    wrongResourceIdentifier: string;
    // The default brand's tag on the Branding list, the Turnstile key labels and the audit log
    // viewer's Filter button.
    defaultBrandTag: string;
    siteKey: string;
    secretKey: string;
    filter: string;
  };
  // Sign-in, two-factor, consent and the auth server's public pages.
  signIn: {
    signIn: string;
    emailRequired: string;
    verifyOtp: string;
    saveRecoveryCodes: string;
    recoveryCodesShown: string;
    continue: string;
    consentTitle: string;
    allow: string;
    notRedirected: string;
    backToApplication: string;
    twoFactor: string;
    useRecoveryCodeLink: string;
    useRecoveryCodeTitle: string;
    verifyRecoveryCode: string;
    wrongRecoveryCode: string;
    signOut: string;
    signedOut: string;
  };
  // The account's two-factor page, in the page language the user chose.
  accountRecoveryCodes: {
    profileSaved: string;
    saveRecoveryCodes: string;
    recoveryCodes: string;
    tenOfTenUnused: string;
    newRecoveryCodesQuestion: string;
  };
  // The password reset email to a user of the regional tag, its form, and the verification wait.
  passwordReset: {
    sendLink: string;
    checkEmail: string;
    subject: string;
    sentence: string;
    setPassword: string;
    passwordSet: string;
    sendCode: string;
    // A wait of 90 seconds, as the verification page formats it.
    verificationWait: string;
    accessDenied: string;
  };
  // Self-registration, with and without email verification (the system project).
  registration: {
    title: string;
    register: string;
    checkEmail: string;
    activationSubject: string;
    choosePassword: string;
    activate: string;
    accountActivated: string;
    accountCreated: string;
  };
};

// Ties a row's regional tag to its own language, so a row cannot ask for another language's region,
// and keeps it apart from the tag itself, which would ask for the catalog by name and leave the
// regional match unchecked.
function row<Tag extends string, Regional extends `${LanguageOf<NoInfer<Tag>>}-${string}`>(
  translation: Omit<Translation<Tag>, "regionalTag"> & { regionalTag: Regional extends NoInfer<Tag> ? never : Regional },
): Translation {
  return translation;
}

export const translations: readonly Translation[] = [
  row({
    name: "German",
    tag: "de",
    dir: "ltr",
    regionalTag: "de-AT",
    region: { typed: "German (Austria)", option: /German \(Austria\)/ },
    console: {
      attributeValue: "Forschung",
      renamedSuffix: "neu",
      cancel: "Abbrechen",
      tokenLifetime: "1 Stunde, 30 Minuten",
      wholeSecondsRefusal: "Geben Sie eine ganze Anzahl von Sekunden mit den Ziffern 0 bis 9 ein.",
      deleteResource: "Ressource löschen",
      wrongResourceIdentifier: "Das ist nicht die Kennung dieser Ressource.",
      defaultBrandTag: "Standard",
      siteKey: "Websiteschlüssel",
      secretKey: "Geheimer Schlüssel",
      filter: "Filtern",
    },
    signIn: {
      signIn: "Anmelden",
      emailRequired: "Geben Sie eine E-Mail-Adresse ein.",
      verifyOtp: "Bestätigen",
      saveRecoveryCodes: "Speichern Sie Ihre Wiederherstellungscodes",
      recoveryCodesShown: "Ihre Wiederherstellungscodes wurden bereits angezeigt",
      continue: "Weiter",
      consentTitle: "Zugriff erlauben",
      allow: "Erlauben",
      notRedirected: "Sie wurden nicht weitergeleitet",
      backToApplication: "Zurück zur Anwendung",
      twoFactor: "Zwei-Faktor-Authentifizierung",
      useRecoveryCodeLink: "Stattdessen einen Wiederherstellungscode verwenden",
      useRecoveryCodeTitle: "Wiederherstellungscode verwenden",
      verifyRecoveryCode: "Bestätigen",
      wrongRecoveryCode: "Dieser Wiederherstellungscode ist falsch oder wurde bereits verwendet.",
      signOut: "Abmelden",
      signedOut: "Abgemeldet",
    },
    accountRecoveryCodes: {
      profileSaved: "Profil gespeichert.",
      saveRecoveryCodes: "Speichern Sie Ihre Wiederherstellungscodes",
      recoveryCodes: "Wiederherstellungscodes",
      tenOfTenUnused: "10 Ihrer 10 Wiederherstellungscodes sind noch unbenutzt.",
      newRecoveryCodesQuestion: "Neue Wiederherstellungscodes anfordern?",
    },
    passwordReset: {
      sendLink: "Link senden",
      checkEmail: "E-Mails prüfen",
      subject: "Passwort zurücksetzen",
      sentence: "um Ihr Passwort zurückzusetzen",
      setPassword: "Passwort festlegen",
      passwordSet: "Passwort festgelegt",
      sendCode: "Code senden",
      verificationWait: "Warten Sie 1 Minute, 30 Sekunden, bevor Sie einen neuen Code anfordern.",
      accessDenied: "Zugriff verweigert",
    },
    registration: {
      title: "Konto erstellen",
      register: "Konto erstellen",
      checkEmail: "E-Mails prüfen",
      activationSubject: "Aktivieren Sie Ihr Konto",
      choosePassword: "Passwort wählen",
      activate: "Konto erstellen",
      accountActivated: "Konto aktiviert",
      accountCreated: "Konto erstellt",
    },
  }),
  row({
    name: "French",
    tag: "fr",
    dir: "ltr",
    regionalTag: "fr-CA",
    region: { typed: "French (Canada)", option: /French \(Canada\)/ },
    console: {
      attributeValue: "Recherche",
      renamedSuffix: "nouveau",
      cancel: "Annuler",
      tokenLifetime: "1 heure et 30 minutes",
      wholeSecondsRefusal: "Saisissez un nombre entier de secondes avec les chiffres de 0 à 9.",
      deleteResource: "Supprimer la ressource",
      wrongResourceIdentifier: "Ce n’est pas l’identifiant de cette ressource.",
      defaultBrandTag: "Par défaut",
      siteKey: "Clé de site",
      secretKey: "Clé secrète",
      filter: "Filtrer",
    },
    signIn: {
      signIn: "Se connecter",
      emailRequired: "L’adresse e-mail est obligatoire.",
      verifyOtp: "Vérifier",
      saveRecoveryCodes: "Enregistrez vos codes de récupération",
      recoveryCodesShown: "Vos codes de récupération ont déjà été affichés",
      continue: "Continuer",
      consentTitle: "Autoriser l’accès",
      allow: "Autoriser",
      notRedirected: "Vous n’avez été redirigé nulle part",
      backToApplication: "Retour à l’application",
      twoFactor: "Authentification à deux facteurs",
      useRecoveryCodeLink: "Utiliser plutôt un code de récupération",
      useRecoveryCodeTitle: "Utiliser un code de récupération",
      verifyRecoveryCode: "Vérifier",
      wrongRecoveryCode: "Ce code de récupération est incorrect ou a déjà été utilisé.",
      signOut: "Se déconnecter",
      signedOut: "Déconnexion effectuée",
    },
    accountRecoveryCodes: {
      profileSaved: "Profil enregistré.",
      saveRecoveryCodes: "Enregistrez vos codes de récupération",
      recoveryCodes: "Codes de récupération",
      tenOfTenUnused: "10 de vos 10 codes de récupération ne sont pas encore utilisés.",
      newRecoveryCodesQuestion: "Obtenir de nouveaux codes de récupération ?",
    },
    passwordReset: {
      sendLink: "Envoyer le lien",
      checkEmail: "Consultez vos e-mails",
      subject: "Réinitialisation du mot de passe",
      sentence: "Pour réinitialiser votre mot de passe",
      setPassword: "Définir le mot de passe",
      passwordSet: "Mot de passe défini",
      sendCode: "Envoyer le code",
      verificationWait: "Patientez 1 minute et 30 secondes avant de demander un nouveau code.",
      accessDenied: "Accès refusé",
    },
    registration: {
      title: "Créer un compte",
      register: "Créer le compte",
      checkEmail: "Consultez vos e-mails",
      activationSubject: "Activez votre compte",
      choosePassword: "Choisir votre mot de passe",
      activate: "Créer le compte",
      accountActivated: "Compte activé",
      accountCreated: "Compte créé",
    },
  }),
  row({
    name: "Italian",
    tag: "it",
    dir: "ltr",
    regionalTag: "it-CH",
    region: { typed: "Italian (Switzerland)", option: /Italian \(Switzerland\)/ },
    console: {
      attributeValue: "Ricerca",
      renamedSuffix: "nuovo",
      cancel: "Annulla",
      tokenLifetime: "1 ora e 30 minuti",
      wholeSecondsRefusal: "Inserisci un numero intero di secondi usando le cifre da 0 a 9.",
      deleteResource: "Elimina risorsa",
      wrongResourceIdentifier: "Questo non è l'identificatore della risorsa.",
      defaultBrandTag: "Predefinito",
      siteKey: "Chiave del sito",
      secretKey: "Chiave segreta",
      filter: "Filtra",
    },
    signIn: {
      signIn: "Accedi",
      emailRequired: "L'email è obbligatoria",
      verifyOtp: "Verifica",
      saveRecoveryCodes: "Salva i tuoi codici di recupero",
      recoveryCodesShown: "I tuoi codici di recupero sono già stati mostrati",
      continue: "Continua",
      consentTitle: "Consenti l'accesso",
      allow: "Consenti",
      notRedirected: "Non è stato effettuato alcun reindirizzamento",
      backToApplication: "Ritorno all'applicazione",
      twoFactor: "Autenticazione a due fattori",
      useRecoveryCodeLink: "Usa invece un codice di recupero",
      useRecoveryCodeTitle: "Usa un codice di recupero",
      verifyRecoveryCode: "Verifica",
      wrongRecoveryCode: "Il codice di recupero non è corretto o è già stato usato.",
      signOut: "Esci",
      signedOut: "Disconnessione completata",
    },
    accountRecoveryCodes: {
      profileSaved: "Profilo salvato.",
      saveRecoveryCodes: "Salva i codici di recupero",
      recoveryCodes: "Codici di recupero",
      tenOfTenUnused: "10 dei tuoi 10 codici di recupero non sono ancora stati usati.",
      newRecoveryCodesQuestion: "Ottenere nuovi codici di recupero?",
    },
    passwordReset: {
      sendLink: "Invia il link",
      checkEmail: "Controlla la tua email",
      subject: "Reimpostazione della password",
      sentence: "Per reimpostare la password",
      setPassword: "Imposta password",
      passwordSet: "Password impostata",
      sendCode: "Invia codice",
      verificationWait: "Attendi 1 minuto e 30 secondi prima di richiedere un altro codice.",
      accessDenied: "Accesso negato",
    },
    registration: {
      title: "Crea un account",
      register: "Crea account",
      checkEmail: "Controlla la tua email",
      activationSubject: "Attiva il tuo account",
      choosePassword: "Scegli la password",
      activate: "Crea account",
      accountActivated: "Account attivato",
      accountCreated: "Account creato",
    },
  }),
  row({
    name: "Indonesian",
    tag: "id",
    dir: "ltr",
    regionalTag: "id-ID",
    region: { typed: "Indonesian (Indonesia)", option: /Indonesian \(Indonesia\)/ },
    console: {
      attributeValue: "Penelitian",
      renamedSuffix: "baru",
      cancel: "Batal",
      tokenLifetime: "1 jam, 30 menit",
      wholeSecondsRefusal: "Masukkan bilangan bulat dalam detik menggunakan angka 0 sampai 9.",
      deleteResource: "Hapus sumber daya",
      wrongResourceIdentifier: "Itu bukan pengenal sumber daya ini.",
      defaultBrandTag: "Bawaan",
      siteKey: "Kunci situs",
      secretKey: "Kunci rahasia",
      filter: "Saring",
    },
    signIn: {
      signIn: "Masuk",
      emailRequired: "Email wajib diisi.",
      verifyOtp: "Verifikasi",
      saveRecoveryCodes: "Simpan kode pemulihan Anda",
      recoveryCodesShown: "Kode pemulihan Anda sudah ditampilkan",
      continue: "Lanjutkan",
      consentTitle: "Izinkan akses",
      allow: "Izinkan",
      notRedirected: "Anda tidak dikirim ke mana pun",
      backToApplication: "Mengembalikan Anda ke aplikasi",
      twoFactor: "Autentikasi dua faktor",
      useRecoveryCodeLink: "Gunakan kode pemulihan",
      useRecoveryCodeTitle: "Gunakan kode pemulihan",
      verifyRecoveryCode: "Verifikasi",
      wrongRecoveryCode: "Kode pemulihan itu salah, atau sudah pernah digunakan.",
      signOut: "Keluar",
      signedOut: "Sudah keluar",
    },
    accountRecoveryCodes: {
      profileSaved: "Profil disimpan.",
      saveRecoveryCodes: "Simpan kode pemulihan Anda",
      recoveryCodes: "Kode pemulihan",
      tenOfTenUnused: "10 dari 10 kode pemulihan Anda belum digunakan.",
      newRecoveryCodesQuestion: "Buat kode pemulihan baru?",
    },
    passwordReset: {
      sendLink: "Kirim tautan atur ulang",
      checkEmail: "Periksa email Anda",
      subject: "Atur ulang kata sandi",
      sentence: "mengatur ulang kata sandi Anda",
      setPassword: "Tetapkan kata sandi",
      passwordSet: "Kata sandi ditetapkan",
      sendCode: "Kirim kode",
      verificationWait: "Tunggu 1 menit, 30 detik sebelum meminta kode lain.",
      accessDenied: "Akses ditolak",
    },
    registration: {
      title: "Buat akun",
      register: "Buat akun",
      checkEmail: "Periksa email Anda",
      activationSubject: "Aktifkan akun Anda",
      choosePassword: "Pilih kata sandi Anda",
      activate: "Buat akun",
      accountActivated: "Akun diaktifkan",
      accountCreated: "Akun dibuat",
    },
  }),
  row({
    name: "Spanish",
    tag: "es",
    dir: "ltr",
    regionalTag: "es-MX",
    region: { typed: "Spanish (Mexico)", option: /Spanish \(Mexico\)/ },
    console: {
      attributeValue: "Investigación",
      renamedSuffix: "nuevo",
      cancel: "Cancelar",
      tokenLifetime: "1 hora y 30 minutos",
      wholeSecondsRefusal: "Escribe un número entero de segundos usando los dígitos del 0 al 9.",
      deleteResource: "Eliminar recurso",
      wrongResourceIdentifier: "Ese no es el identificador de este recurso.",
      defaultBrandTag: "Predeterminada",
      siteKey: "Clave del sitio",
      secretKey: "Clave secreta",
      filter: "Filtrar",
    },
    signIn: {
      signIn: "Iniciar sesión",
      emailRequired: "El correo electrónico es obligatorio.",
      verifyOtp: "Verificar",
      saveRecoveryCodes: "Guarda tus códigos de recuperación",
      recoveryCodesShown: "Tus códigos de recuperación ya se mostraron",
      continue: "Continuar",
      consentTitle: "Permitir acceso",
      allow: "Permitir",
      notRedirected: "No se te ha redirigido a ningún sitio",
      backToApplication: "Volviendo a la aplicación",
      twoFactor: "Autenticación de dos factores",
      useRecoveryCodeLink: "Usar un código de recuperación",
      useRecoveryCodeTitle: "Usa un código de recuperación",
      verifyRecoveryCode: "Verificar",
      wrongRecoveryCode: "Ese código de recuperación no es correcto o ya se usó.",
      signOut: "Cerrar sesión",
      signedOut: "Sesión cerrada",
    },
    accountRecoveryCodes: {
      profileSaved: "Perfil guardado.",
      saveRecoveryCodes: "Guarda tus códigos de recuperación",
      recoveryCodes: "Códigos de recuperación",
      tenOfTenUnused: "Te quedan 10 de tus 10 códigos de recuperación sin usar.",
      newRecoveryCodesQuestion: "¿Obtener códigos de recuperación nuevos?",
    },
    passwordReset: {
      sendLink: "Enviar enlace",
      checkEmail: "Revisa tu correo",
      subject: "Restablecimiento de contraseña",
      sentence: "Para restablecer tu contraseña",
      setPassword: "Establecer contraseña",
      passwordSet: "Contraseña establecida",
      sendCode: "Enviar código",
      verificationWait: "Espera 1 minuto y 30 segundos antes de solicitar otro código.",
      accessDenied: "Acceso denegado",
    },
    registration: {
      title: "Crear una cuenta",
      register: "Crear cuenta",
      checkEmail: "Revisa tu correo",
      activationSubject: "Activa tu cuenta",
      choosePassword: "Elige tu contraseña",
      activate: "Crear cuenta",
      accountActivated: "Cuenta activada",
      accountCreated: "Cuenta creada",
    },
  }),
  // pt-PT has no catalog of its own: a browser or user asking for it is served the pt-BR one.
  row({
    name: "Portuguese (Brazil)",
    tag: "pt-BR",
    dir: "ltr",
    regionalTag: "pt-PT",
    region: { typed: "Portuguese (Portugal)", option: /Portuguese \(Portugal\)/ },
    console: {
      attributeValue: "Pesquisa",
      renamedSuffix: "novo",
      cancel: "Cancelar",
      tokenLifetime: "1 hora e 30 minutos",
      wholeSecondsRefusal: "Informe um número inteiro de segundos usando os dígitos de 0 a 9.",
      deleteResource: "Excluir recurso",
      wrongResourceIdentifier: "Este não é o identificador deste recurso.",
      defaultBrandTag: "Padrão",
      siteKey: "Chave do site",
      secretKey: "Chave secreta",
      filter: "Filtrar",
    },
    signIn: {
      signIn: "Entrar",
      emailRequired: "O e-mail é obrigatório.",
      verifyOtp: "Verificar",
      saveRecoveryCodes: "Guarde seus códigos de recuperação",
      recoveryCodesShown: "Seus códigos de recuperação já foram mostrados",
      continue: "Continuar",
      consentTitle: "Permitir acesso",
      allow: "Permitir",
      notRedirected: "Você não foi enviado a lugar nenhum",
      backToApplication: "Levando você de volta ao aplicativo",
      twoFactor: "Autenticação de dois fatores",
      useRecoveryCodeLink: "Usar um código de recuperação",
      useRecoveryCodeTitle: "Use um código de recuperação",
      verifyRecoveryCode: "Verificar",
      wrongRecoveryCode: "Esse código de recuperação não está correto ou já foi usado.",
      signOut: "Sair",
      signedOut: "Sessão encerrada",
    },
    accountRecoveryCodes: {
      profileSaved: "Perfil salvo.",
      saveRecoveryCodes: "Guarde seus códigos de recuperação",
      recoveryCodes: "Códigos de recuperação",
      tenOfTenUnused: "10 dos seus 10 códigos de recuperação ainda não foram usados.",
      newRecoveryCodesQuestion: "Gerar novos códigos de recuperação?",
    },
    passwordReset: {
      sendLink: "Enviar link de redefinição",
      checkEmail: "Verifique seu e-mail",
      subject: "Redefinição de senha",
      sentence: "redefinir sua senha",
      setPassword: "Definir senha",
      passwordSet: "Senha definida",
      sendCode: "Enviar código",
      verificationWait: "Aguarde 1 minuto e 30 segundos antes de pedir outro código.",
      accessDenied: "Acesso negado",
    },
    registration: {
      title: "Criar uma conta",
      register: "Criar conta",
      checkEmail: "Verifique seu e-mail",
      activationSubject: "Ative sua conta",
      choosePassword: "Escolha sua senha",
      activate: "Criar conta",
      accountActivated: "Conta ativada",
      accountCreated: "Conta criada",
    },
  }),
  row({
    name: "Polish",
    tag: "pl",
    dir: "ltr",
    regionalTag: "pl-PL",
    region: { typed: "Polish (Poland)", option: /Polish \(Poland\)/ },
    console: {
      attributeValue: "Badania",
      renamedSuffix: "nowy",
      cancel: "Anuluj",
      tokenLifetime: "1 godzina i 30 minut",
      wholeSecondsRefusal: "Wpisz całkowitą liczbę sekund, używając cyfr od 0 do 9.",
      deleteResource: "Usuń zasób",
      wrongResourceIdentifier: "To nie jest identyfikator tego zasobu.",
      defaultBrandTag: "Domyślna",
      siteKey: "Klucz witryny",
      secretKey: "Klucz tajny",
      filter: "Filtruj",
    },
    signIn: {
      signIn: "Zaloguj się",
      emailRequired: "Podaj adres e-mail.",
      verifyOtp: "Zweryfikuj",
      saveRecoveryCodes: "Zapisz kody odzyskiwania",
      recoveryCodesShown: "Kody odzyskiwania zostały już pokazane",
      continue: "Kontynuuj",
      consentTitle: "Zezwól na dostęp",
      allow: "Zezwól",
      notRedirected: "Nie nastąpiło żadne przekierowanie",
      backToApplication: "Powrót do aplikacji",
      twoFactor: "Uwierzytelnianie dwuskładnikowe",
      useRecoveryCodeLink: "Użyj kodu odzyskiwania",
      useRecoveryCodeTitle: "Użyj kodu odzyskiwania",
      verifyRecoveryCode: "Zweryfikuj",
      wrongRecoveryCode: "Ten kod odzyskiwania jest nieprawidłowy albo został już użyty.",
      signOut: "Wyloguj się",
      signedOut: "Wylogowano",
    },
    accountRecoveryCodes: {
      profileSaved: "Zapisano profil.",
      saveRecoveryCodes: "Zapisz kody odzyskiwania",
      recoveryCodes: "Kody odzyskiwania",
      tenOfTenUnused: "10 z 10 twoich kodów odzyskiwania pozostaje nieużytych.",
      newRecoveryCodesQuestion: "Wygenerować nowe kody odzyskiwania?",
    },
    passwordReset: {
      sendLink: "Wyślij link",
      checkEmail: "Sprawdź skrzynkę e-mail",
      subject: "Resetowanie hasła",
      sentence: "Aby zresetować hasło",
      setPassword: "Ustaw hasło",
      passwordSet: "Ustawiono hasło",
      sendCode: "Wyślij kod",
      verificationWait: "Czas do wysłania kolejnego kodu: 1 minuta i 30 sekund.",
      accessDenied: "Brak dostępu",
    },
    registration: {
      title: "Utwórz konto",
      register: "Utwórz konto",
      checkEmail: "Sprawdź skrzynkę e-mail",
      activationSubject: "Aktywuj konto",
      choosePassword: "Ustaw hasło",
      activate: "Utwórz konto",
      accountActivated: "Aktywowano konto",
      accountCreated: "Utworzono konto",
    },
  }),
  row({
    name: "Russian",
    tag: "ru",
    dir: "ltr",
    regionalTag: "ru-KZ",
    region: { typed: "Russian (Kazakhstan)", option: /Russian \(Kazakhstan\)/ },
    console: {
      attributeValue: "Исследования",
      // A client identifier takes Latin letters: новый, as the legal document short name writes it.
      renamedSuffix: "novyy",
      cancel: "Отмена",
      tokenLifetime: "1 час 30 минут",
      wholeSecondsRefusal: "Введите целое число секунд, используя цифры от 0 до 9.",
      deleteResource: "Удалить ресурс",
      wrongResourceIdentifier: "Это не идентификатор этого ресурса.",
      defaultBrandTag: "По умолчанию",
      siteKey: "Ключ сайта",
      secretKey: "Секретный ключ",
      filter: "Фильтровать",
    },
    signIn: {
      signIn: "Войти",
      emailRequired: "Введите адрес электронной почты.",
      verifyOtp: "Подтвердить",
      saveRecoveryCodes: "Сохраните коды восстановления",
      recoveryCodesShown: "Коды восстановления уже были показаны",
      continue: "Продолжить",
      consentTitle: "Предоставление доступа",
      allow: "Разрешить",
      notRedirected: "Перенаправление не выполнено",
      backToApplication: "Возвращаем вас в приложение",
      twoFactor: "Двухфакторная аутентификация",
      useRecoveryCodeLink: "Использовать код восстановления",
      useRecoveryCodeTitle: "Использовать код восстановления",
      verifyRecoveryCode: "Подтвердить",
      wrongRecoveryCode: "Неверный код восстановления, или он уже был использован.",
      signOut: "Выйти",
      signedOut: "Выход выполнен",
    },
    accountRecoveryCodes: {
      profileSaved: "Профиль сохранен.",
      saveRecoveryCodes: "Сохраните коды восстановления",
      recoveryCodes: "Коды восстановления",
      tenOfTenUnused: "Не использовано 10 из 10 ваших кодов восстановления.",
      newRecoveryCodesQuestion: "Получить новые коды восстановления?",
    },
    passwordReset: {
      sendLink: "Отправить ссылку",
      checkEmail: "Проверьте почту",
      subject: "Сброс пароля",
      sentence: "Чтобы сбросить пароль",
      setPassword: "Установить пароль",
      passwordSet: "Пароль установлен",
      sendCode: "Отправить код",
      verificationWait: "До следующего запроса кода: 1 минута 30 секунд.",
      accessDenied: "Доступ запрещен",
    },
    registration: {
      title: "Создание аккаунта",
      register: "Создать аккаунт",
      checkEmail: "Проверьте почту",
      activationSubject: "Активируйте аккаунт",
      choosePassword: "Выберите пароль",
      activate: "Создать аккаунт",
      accountActivated: "Аккаунт активирован",
      accountCreated: "Аккаунт создан",
    },
  }),
  // ja-JP is the only regional tag of Japanese the Language and region list offers.
  row({
    name: "Japanese",
    tag: "ja",
    dir: "ltr",
    regionalTag: "ja-JP",
    region: { typed: "Japanese (Japan)", option: /Japanese \(Japan\)/ },
    console: {
      attributeValue: "研究",
      // A client identifier takes Latin letters: 新しい, written in rōmaji.
      renamedSuffix: "atarashii",
      cancel: "キャンセル",
      tokenLifetime: "1 時間 30 分",
      wholeSecondsRefusal: "0 から 9 の数字を使って秒数を整数で入力してください。",
      deleteResource: "リソースを削除",
      wrongResourceIdentifier: "このリソースの識別子と一致しません。",
      defaultBrandTag: "デフォルト",
      siteKey: "サイトキー",
      secretKey: "シークレットキー",
      filter: "絞り込み",
    },
    signIn: {
      signIn: "ログイン",
      emailRequired: "メールアドレスは必須です。",
      verifyOtp: "確認",
      saveRecoveryCodes: "リカバリーコードを保存してください",
      recoveryCodesShown: "リカバリーコードはすでに表示されています",
      continue: "続行",
      consentTitle: "アクセスの許可",
      allow: "許可",
      notRedirected: "どこにも移動していません",
      backToApplication: "アプリケーションに戻っています",
      twoFactor: "二要素認証",
      useRecoveryCodeLink: "代わりにリカバリーコードを使用",
      useRecoveryCodeTitle: "リカバリーコードを使用",
      verifyRecoveryCode: "確認",
      wrongRecoveryCode: "リカバリーコードが正しくないか、すでに使用されています。",
      signOut: "ログアウト",
      signedOut: "ログアウトしました",
    },
    accountRecoveryCodes: {
      profileSaved: "プロフィールを保存しました。",
      saveRecoveryCodes: "リカバリーコードを保存してください",
      recoveryCodes: "リカバリーコード",
      tenOfTenUnused: "10 個のリカバリーコードのうち、10 個が未使用です。",
      newRecoveryCodesQuestion: "新しいリカバリーコードを取得しますか？",
    },
    passwordReset: {
      sendLink: "リセットリンクを送信",
      checkEmail: "メールを確認してください",
      subject: "パスワードのリセット",
      sentence: "パスワードをリセットできます",
      setPassword: "パスワードを設定",
      passwordSet: "パスワードを設定しました",
      sendCode: "コードを送信",
      verificationWait: "1 分 30 秒後に、もう一度コードをリクエストできます。",
      accessDenied: "アクセス権がありません",
    },
    registration: {
      title: "アカウントを作成",
      register: "アカウントを作成",
      checkEmail: "メールを確認してください",
      activationSubject: "アカウントの有効化",
      choosePassword: "パスワードを設定",
      activate: "アカウントを作成",
      accountActivated: "アカウントを有効化しました",
      accountCreated: "アカウントを作成しました",
    },
  }),
  // zh-CN reaches Simplified Chinese as the browser of a reader in China sends it; the catalog's own
  // tag, zh-Hans, is what the page's <html lang> and the email's say.
  row({
    name: "Simplified Chinese",
    tag: "zh-Hans",
    dir: "ltr",
    regionalTag: "zh-CN",
    region: { typed: "Chinese (China)", option: /Chinese \(China\)/ },
    console: {
      attributeValue: "研究",
      // A client identifier takes Latin letters: 新, written in pinyin.
      renamedSuffix: "xin",
      cancel: "取消",
      tokenLifetime: "1小时30分钟",
      wholeSecondsRefusal: "请使用数字 0 到 9 输入整数秒数。",
      deleteResource: "删除资源",
      wrongResourceIdentifier: "这不是此资源的标识符。",
      defaultBrandTag: "默认",
      siteKey: "站点密钥",
      secretKey: "私密密钥",
      filter: "筛选",
    },
    signIn: {
      signIn: "登录",
      emailRequired: "电子邮件地址为必填项。",
      verifyOtp: "验证",
      saveRecoveryCodes: "保存您的恢复代码",
      recoveryCodesShown: "您的恢复代码已经显示过",
      continue: "继续",
      consentTitle: "允许访问",
      allow: "允许",
      notRedirected: "您没有被转到任何地方",
      backToApplication: "正在将您带回应用",
      twoFactor: "双因素认证",
      useRecoveryCodeLink: "改用恢复代码",
      useRecoveryCodeTitle: "使用恢复代码",
      verifyRecoveryCode: "验证",
      wrongRecoveryCode: "恢复代码无效或已使用。",
      signOut: "退出登录",
      signedOut: "已退出登录",
    },
    accountRecoveryCodes: {
      profileSaved: "个人资料已保存。",
      saveRecoveryCodes: "保存您的恢复代码",
      recoveryCodes: "恢复代码",
      tenOfTenUnused: "您的10个恢复代码中有10个未使用。",
      newRecoveryCodesQuestion: "获取新的恢复代码？",
    },
    passwordReset: {
      sendLink: "发送重置链接",
      checkEmail: "请查收电子邮件",
      subject: "重置密码",
      sentence: "您可以点击下面的链接重置密码",
      setPassword: "设置密码",
      passwordSet: "密码已设置",
      sendCode: "发送验证码",
      verificationWait: "请等待1分钟30秒钟后再请求新的验证码。",
      accessDenied: "无访问权限",
    },
    registration: {
      title: "创建账户",
      register: "创建账户",
      checkEmail: "请查收电子邮件",
      activationSubject: "激活您的账户",
      choosePassword: "设置您的密码",
      activate: "创建账户",
      accountActivated: "账户已激活",
      accountCreated: "账户已创建",
    },
  }),
  // ko-KR reaches Korean as the browser of a reader in South Korea sends it; the catalog's own tag,
  // ko, is what the page's <html lang> and the email's say.
  row({
    name: "Korean",
    tag: "ko",
    dir: "ltr",
    regionalTag: "ko-KR",
    region: { typed: "Korean (South Korea)", option: /Korean \(South Korea\)/ },
    console: {
      attributeValue: "연구",
      // A client identifier takes Latin letters: 새, romanized.
      renamedSuffix: "sae",
      cancel: "취소",
      tokenLifetime: "1시간 30분",
      wholeSecondsRefusal: "숫자 0부터 9까지 사용하여 초 단위의 정수를 입력하세요.",
      deleteResource: "리소스 삭제",
      wrongResourceIdentifier: "이 리소스의 식별자가 아닙니다.",
      defaultBrandTag: "기본",
      siteKey: "사이트 키",
      secretKey: "비밀 키",
      filter: "필터",
    },
    signIn: {
      signIn: "로그인",
      emailRequired: "이메일 주소를 입력하세요.",
      verifyOtp: "확인",
      saveRecoveryCodes: "복구 코드 저장",
      recoveryCodesShown: "복구 코드가 이미 표시되었습니다",
      continue: "계속",
      consentTitle: "액세스 허용",
      allow: "허용",
      notRedirected: "다른 곳으로 이동하지 않았습니다",
      backToApplication: "애플리케이션으로 돌아가는 중",
      twoFactor: "2단계 인증",
      useRecoveryCodeLink: "복구 코드 사용",
      useRecoveryCodeTitle: "복구 코드 사용",
      verifyRecoveryCode: "확인",
      wrongRecoveryCode: "복구 코드가 올바르지 않거나 이미 사용된 코드입니다.",
      signOut: "로그아웃",
      signedOut: "로그아웃됨",
    },
    accountRecoveryCodes: {
      profileSaved: "프로필을 저장했습니다.",
      saveRecoveryCodes: "복구 코드 저장",
      recoveryCodes: "복구 코드",
      tenOfTenUnused: "복구 코드 10개 중 10개가 사용되지 않았습니다.",
      newRecoveryCodesQuestion: "새 복구 코드를 받으시겠습니까?",
    },
    passwordReset: {
      sendLink: "재설정 링크 보내기",
      checkEmail: "이메일 확인",
      subject: "비밀번호 재설정",
      sentence: "비밀번호를 재설정할 수 있습니다",
      setPassword: "비밀번호 설정",
      passwordSet: "비밀번호가 설정되었습니다",
      sendCode: "코드 보내기",
      verificationWait: "1분 30초 후에 코드를 다시 요청하세요.",
      accessDenied: "접근 거부됨",
    },
    registration: {
      title: "계정 만들기",
      register: "계정 만들기",
      checkEmail: "이메일 확인",
      activationSubject: "계정을 활성화하세요",
      choosePassword: "비밀번호 설정",
      activate: "계정 만들기",
      accountActivated: "계정이 활성화되었습니다",
      accountCreated: "계정이 만들어졌습니다",
    },
  }),
  // hi-IN reaches Hindi as the browser of a reader in India sends it; the catalog's own tag, hi, is
  // what the page's <html lang> and the email's say.
  row({
    name: "Hindi",
    tag: "hi",
    dir: "ltr",
    regionalTag: "hi-IN",
    region: { typed: "Hindi (India)", option: /Hindi \(India\)/ },
    console: {
      attributeValue: "शोध",
      // A client identifier takes Latin letters: नया, romanized.
      renamedSuffix: "naya",
      cancel: "रद्द करें",
      tokenLifetime: "1 घंटा और 30 मिनट",
      wholeSecondsRefusal: "0 से 9 तक के अंकों का उपयोग करके सेकंड की पूरी संख्या दर्ज करें।",
      deleteResource: "संसाधन मिटाएं",
      wrongResourceIdentifier: "यह इस संसाधन का आइडेंटिफ़ायर नहीं है।",
      defaultBrandTag: "डिफ़ॉल्ट",
      siteKey: "साइट कुंजी",
      secretKey: "सीक्रेट कुंजी",
      filter: "फ़िल्टर करें",
    },
    signIn: {
      signIn: "लॉग इन करें",
      emailRequired: "ईमेल पता ज़रूरी है।",
      verifyOtp: "पुष्टि करें",
      saveRecoveryCodes: "अपने रिकवरी कोड सेव करें",
      recoveryCodesShown: "आपके रिकवरी कोड पहले ही दिखाए जा चुके हैं",
      continue: "जारी रखें",
      consentTitle: "पहुंच की अनुमति दें",
      allow: "अनुमति दें",
      notRedirected: "आपको कहीं नहीं भेजा गया है",
      backToApplication: "ऐप्लिकेशन पर वापस भेजा जा रहा है",
      twoFactor: "टू-फ़ैक्टर ऑथेंटिकेशन",
      useRecoveryCodeLink: "इसके बजाय रिकवरी कोड का उपयोग करें",
      useRecoveryCodeTitle: "रिकवरी कोड का उपयोग करें",
      verifyRecoveryCode: "पुष्टि करें",
      wrongRecoveryCode: "यह रिकवरी कोड सही नहीं है, या इसका उपयोग पहले ही हो चुका है।",
      signOut: "लॉग आउट करें",
      signedOut: "लॉग आउट हो गया",
    },
    accountRecoveryCodes: {
      profileSaved: "प्रोफ़ाइल सेव कर दी गई है।",
      saveRecoveryCodes: "अपने रिकवरी कोड सेव करें",
      recoveryCodes: "रिकवरी कोड",
      tenOfTenUnused: "आपके 10 रिकवरी कोड में से 10 का उपयोग नहीं हुआ है।",
      newRecoveryCodesQuestion: "नए रिकवरी कोड लेने हैं?",
    },
    passwordReset: {
      sendLink: "रीसेट लिंक भेजें",
      checkEmail: "अपना ईमेल देखें",
      subject: "पासवर्ड रीसेट",
      sentence: "अपना पासवर्ड रीसेट करने के लिए",
      setPassword: "पासवर्ड सेट करें",
      passwordSet: "पासवर्ड सेट हो गया",
      sendCode: "कोड भेजें",
      verificationWait: "दूसरा कोड मांगने से पहले 1 मिनट और 30 सेकंड रुकें।",
      accessDenied: "ऐक्सेस नहीं है",
    },
    registration: {
      title: "खाता बनाएं",
      register: "खाता बनाएं",
      checkEmail: "अपना ईमेल देखें",
      activationSubject: "अपना खाता सक्रिय करें",
      choosePassword: "अपना पासवर्ड चुनें",
      activate: "खाता बनाएं",
      accountActivated: "खाता सक्रिय हो गया",
      accountCreated: "खाता बन गया",
    },
  }),
  // Arabic, read right to left: every page the walk reads, and the email's <html>, are marked rtl
  // (#667). ar-EG reaches it as the browser of a reader in Egypt sends it; the catalog's own tag, ar,
  // is what the page's <html lang> and the email's say. The verification wait holds its duration,
  // an Arabic one, in U+2068 FIRST STRONG ISOLATE and U+2069 POP DIRECTIONAL ISOLATE, as the
  // script's formatter writes it on a right-to-left page (#667 decision 17).
  row({
    name: "Arabic",
    tag: "ar",
    dir: "rtl",
    regionalTag: "ar-EG",
    region: { typed: "Arabic (Egypt)", option: /Arabic \(Egypt\)/ },
    console: {
      attributeValue: "بحث",
      // A client identifier takes Latin letters: جديد, romanized.
      renamedSuffix: "jadid",
      cancel: "إلغاء",
      tokenLifetime: "ساعة و30 دقيقة",
      wholeSecondsRefusal: "يرجى إدخال عدد صحيح من الثواني باستخدام الأرقام من 0 إلى 9.",
      deleteResource: "حذف المورد",
      wrongResourceIdentifier: "هذا ليس معرف هذا المورد.",
      defaultBrandTag: "افتراضية",
      siteKey: "مفتاح الموقع",
      secretKey: "المفتاح السري",
      filter: "تصفية",
    },
    signIn: {
      signIn: "تسجيل الدخول",
      emailRequired: "البريد الإلكتروني مطلوب.",
      verifyOtp: "التحقق",
      saveRecoveryCodes: "حفظ رموز الاسترداد",
      recoveryCodesShown: "سبق عرض رموز الاسترداد الخاصة بك",
      continue: "متابعة",
      consentTitle: "السماح بالوصول",
      allow: "السماح",
      notRedirected: "لم تتم إعادة توجيهك إلى أي مكان",
      backToApplication: "جارٍ إعادتك إلى التطبيق",
      twoFactor: "المصادقة الثنائية",
      useRecoveryCodeLink: "استخدام رمز استرداد بدلًا من ذلك",
      useRecoveryCodeTitle: "استخدام رمز استرداد",
      verifyRecoveryCode: "التحقق",
      wrongRecoveryCode: "رمز الاسترداد هذا غير صحيح، أو سبق استخدامه.",
      signOut: "تسجيل الخروج",
      signedOut: "تم تسجيل الخروج",
    },
    accountRecoveryCodes: {
      profileSaved: "تم حفظ الملف الشخصي.",
      saveRecoveryCodes: "حفظ رموز الاسترداد",
      recoveryCodes: "رموز الاسترداد",
      tenOfTenUnused: "10 من رموز الاسترداد العشرة غير مستخدمة.",
      newRecoveryCodesQuestion: "الحصول على رموز استرداد جديدة؟",
    },
    passwordReset: {
      sendLink: "إرسال رابط إعادة التعيين",
      checkEmail: "التحقق من بريدك الإلكتروني",
      subject: "إعادة تعيين كلمة المرور",
      sentence: "يمكنك إعادة تعيين كلمة المرور",
      setPassword: "تعيين كلمة المرور",
      passwordSet: "تم تعيين كلمة المرور",
      sendCode: "إرسال الرمز",
      verificationWait: "مدة الانتظار قبل طلب رمز آخر: ⁨دقيقة و30 ثانية⁩.",
      accessDenied: "تم رفض الوصول",
    },
    registration: {
      title: "إنشاء حساب",
      register: "إنشاء الحساب",
      checkEmail: "التحقق من بريدك الإلكتروني",
      activationSubject: "تفعيل حسابك",
      choosePassword: "اختيار كلمة المرور",
      activate: "إنشاء الحساب",
      accountActivated: "تم تفعيل الحساب",
      accountCreated: "تم إنشاء الحساب",
    },
  }),
  // sw-KE reaches Swahili as the browser of a reader in Kenya sends it; the catalog's own tag, sw,
  // is what the page's <html lang> and the email's say.
  row({
    name: "Swahili",
    tag: "sw",
    dir: "ltr",
    regionalTag: "sw-KE",
    region: { typed: "Swahili (Kenya)", option: /Swahili \(Kenya\)/ },
    console: {
      attributeValue: "Utafiti",
      renamedSuffix: "mpya",
      cancel: "Ghairi",
      tokenLifetime: "saa 1 na dakika 30",
      wholeSecondsRefusal: "Ingiza nambari kamili ya sekunde kwa kutumia tarakimu 0 hadi 9.",
      deleteResource: "Futa rasilimali",
      wrongResourceIdentifier: "Hicho si kitambulisho cha rasilimali hii.",
      defaultBrandTag: "Chaguo-msingi",
      siteKey: "Ufunguo wa tovuti",
      secretKey: "Ufunguo wa siri",
      filter: "Chuja",
    },
    signIn: {
      signIn: "Ingia",
      emailRequired: "Barua pepe inahitajika.",
      verifyOtp: "Thibitisha",
      saveRecoveryCodes: "Hifadhi misimbo yako ya kurejesha akaunti",
      recoveryCodesShown: "Misimbo yako ya kurejesha akaunti tayari imeonyeshwa",
      continue: "Endelea",
      consentTitle: "Ruhusu ufikiaji",
      allow: "Ruhusu",
      notRedirected: "Hujatumwa popote",
      backToApplication: "Tunakurudisha kwenye programu",
      twoFactor: "Uthibitishaji wa hatua mbili",
      useRecoveryCodeLink: "Tumia msimbo wa kurejesha akaunti badala yake",
      useRecoveryCodeTitle: "Tumia msimbo wa kurejesha akaunti",
      verifyRecoveryCode: "Thibitisha",
      wrongRecoveryCode: "Msimbo huo wa kurejesha akaunti si sahihi, au tayari umetumika.",
      signOut: "Ondoka",
      signedOut: "Umeondoka",
    },
    accountRecoveryCodes: {
      profileSaved: "Wasifu umehifadhiwa.",
      saveRecoveryCodes: "Hifadhi misimbo yako ya kurejesha akaunti",
      recoveryCodes: "Misimbo ya kurejesha akaunti",
      tenOfTenUnused: "Misimbo 10 kati ya misimbo yako 10 ya kurejesha akaunti haijatumika.",
      newRecoveryCodesQuestion: "Upate misimbo mipya ya kurejesha akaunti?",
    },
    passwordReset: {
      sendLink: "Tuma kiungo cha kuweka upya",
      checkEmail: "Angalia barua pepe yako",
      subject: "Weka upya nenosiri",
      sentence: "kuweka upya nenosiri lako",
      setPassword: "Weka nenosiri",
      passwordSet: "Nenosiri limewekwa",
      sendCode: "Tuma msimbo",
      verificationWait: "Subiri muda wa dakika 1 na sekunde 30 kabla ya kuomba msimbo mwingine.",
      accessDenied: "Ufikiaji umekataliwa",
    },
    registration: {
      title: "Fungua akaunti",
      register: "Fungua akaunti",
      checkEmail: "Angalia barua pepe yako",
      activationSubject: "Wezesha akaunti yako",
      choosePassword: "Chagua nenosiri lako",
      activate: "Fungua akaunti",
      accountActivated: "Akaunti imewezeshwa",
      accountCreated: "Akaunti imefunguliwa",
    },
  }),
];

// The page is in the row's language, read in the row's direction, and fits the viewport: the page
// does not scroll sideways, and no visible button, tab, table header, page title, open dialog,
// alert or option card overflows, except one inside a table that scrolls sideways by design, or
// one wholly beyond the edge a line starts from, where the console's closed drawer waits: the left
// edge of a page read left to right, the right edge of one read right to left. No untranslated
// message key shows.
export async function fitsIn(page: Page, translation: Translation) {
  await expect(page.locator("html")).toHaveAttribute("lang", translation.tag);
  await expect(page.locator("html")).toHaveAttribute("dir", translation.dir);
  await expect(page.locator("h1")).toBeVisible();
  // Let tab-bar wrapping and searchable selects finish their initial layout.
  await page.evaluate(() => new Promise<void>((resolve) => requestAnimationFrame(() => requestAnimationFrame(() => resolve()))));
  const overflow = await page.evaluate(() => {
    const width = document.documentElement.clientWidth;
    const rightToLeft = getComputedStyle(document.documentElement).direction === "rtl";
    const problems: string[] = [];
    if (document.documentElement.scrollWidth > width) problems.push("page scrolls horizontally");
    for (const element of document.querySelectorAll<HTMLElement>("button, .tab-item, th, .page-title, dialog[open], [role=alert], .option-card")) {
      if (!element.checkVisibility() || element.closest(".table-scroll") || element.classList.contains("sr-only")) continue;
      const box = element.getBoundingClientRect();
      if ((rightToLeft ? box.left >= width : box.right <= 0) || box.width <= 1) continue;
      if (box.left < -1 || box.right > width + 1 || element.scrollWidth > element.clientWidth + 1) {
        problems.push(`${element.tagName}: ${element.textContent?.trim().slice(0, 90)}`);
      }
    }
    return problems;
  });
  expect(overflow, page.url()).toEqual([]);
  await expect(page.locator("body")).not.toContainText(/\b(?:adminconsole|validator|handler)\.[a-z_]+\./);
}
