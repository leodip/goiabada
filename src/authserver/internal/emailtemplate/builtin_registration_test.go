package emailtemplate

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The registration, setup, verification and test emails are sent from their built-in definitions
// (#818): each is found by its identifier (decision 6), offers the placeholders decisions 3 and 4
// give it, and reads in each language as its template file read, the expiry sentence of the
// activation link and the setup email now reading the lifetime, and the verification code gaining
// one.

// builtInByID answers the built-in definition whose identifier is id, failing the test when there
// is none.
func builtInByID(t *testing.T, id string) *Email {
	t.Helper()
	for _, email := range BuiltIns() {
		if email.ID == id {
			return email
		}
	}
	require.Failf(t, "no built-in definition", "there is no built-in email %q", id)
	return nil
}

// renderedIn renders email's built-in text in lang with values, in testLook, and answers the subject
// and the body.
func renderedIn(t *testing.T, email *Email, lang string, values Values) (string, string) {
	t.Helper()
	text, ok := email.BuiltIn[lang]
	require.True(t, ok, "%s is written in %s", email.ID, lang)
	rendered, err := email.Render(lang, text, values, testLook)
	require.NoError(t, err)
	return rendered.Subject, string(rendered.Body)
}

// The identifiers and placeholders of decisions 3, 4 and 6.
func TestBuiltIns_TheRegistrationSetupVerificationAndTestEmails(t *testing.T) {
	for _, tc := range []struct {
		id           string
		placeholders []Placeholder
	}{
		{"activation_link", []Placeholder{{Name: AppName}, {Name: Link, Required: true}, {Name: Button}, {Name: Expiry}}},
		{"welcome", []Placeholder{{Name: AppName}, {Name: Link}, {Name: Button}}},
		{"registration_existing_account", []Placeholder{{Name: AppName}, {Name: Link}}},
		{"new_user_setup", []Placeholder{{Name: AppName}, {Name: Name}, {Name: Link, Required: true}, {Name: Button}, {Name: Expiry}}},
		{"verification_code", []Placeholder{{Name: AppName}, {Name: Name}, {Name: Code, Required: true}, {Name: Expiry}}},
		{"test", []Placeholder{{Name: AppName}}},
	} {
		t.Run(tc.id, func(t *testing.T) {
			assert.Equal(t, tc.placeholders, builtInByID(t, tc.id).Placeholders)
		})
	}
}

// The activation link: its subject, its button, the sentence that says what the link does, and the
// one that says how long it lasts, which reads the link's lifetime.
func TestActivationLink_InEachLanguage(t *testing.T) {
	email := builtInByID(t, "activation_link")
	// A lifetime the text has never said, so a sentence that wrote today's five minutes out would fail.
	values := testValues
	values.Expiry = 10 * time.Minute
	for _, tc := range []struct {
		lang, subject, button, greeting, sentence, expiry string
	}{
		{"en", "Activate your account", "Activate account", "Hello,",
			"To finish creating your Acme Portal account, click the link below and choose a password:",
			"The link expires in 10 minutes. If you have trouble clicking it, copy and paste it into your web browser."},
		{"de", "Aktivieren Sie Ihr Konto", "Konto aktivieren", "Guten Tag,",
			"öffnen Sie diesen Link und wählen Sie ein Passwort, um Ihr Konto bei Acme Portal fertig einzurichten:",
			"Der Link läuft nach 10 Minuten ab. Falls er sich nicht öffnen lässt, kopieren Sie ihn und fügen Sie ihn in die Adresszeile Ihres Browsers ein."},
		{"es", "Activa tu cuenta", "Activar cuenta", "Hola:",
			"Para terminar de crear tu cuenta de Acme Portal, abre este enlace y elige una contraseña:",
			"El enlace caduca en 10 minutos. Si no puedes abrirlo, copia y pega la dirección en tu navegador."},
		{"fr", "Activez votre compte", "Activer le compte", "Bonjour,",
			"Pour terminer la création de votre compte Acme Portal, cliquez sur le lien ci-dessous et choisissez un mot de passe\u00a0:",
			"Le lien expire dans 10 minutes. S’il ne s’ouvre pas, copiez-le et collez-le dans votre navigateur."},
		{"id", "Aktifkan akun Anda", "Aktifkan akun", "Halo,",
			"Untuk menyelesaikan pembuatan akun Acme Portal Anda, buka tautan di bawah ini dan pilih kata sandi:",
			"Tautan ini kedaluwarsa dalam 10 menit. Jika tautan tidak dapat dibuka, salin dan tempel tautan tersebut ke browser Anda."},
		{"it", "Attiva il tuo account", "Attiva l'account", "Ciao,",
			"Per completare la creazione del tuo account Acme Portal, apri questo link e scegli una password:",
			"Il link scade tra 10 minuti. Se non riesci ad aprirlo, copialo e incollalo nel browser."},
		// Japanese opens with no greeting where the email offers no name (#662 decision 3): its first
		// paragraph is the sentence.
		{"ja", "アカウントの有効化", "アカウントを有効化",
			"Acme Portal のアカウント作成を完了するには、以下のリンクをクリックしてパスワードを設定してください。",
			"Acme Portal のアカウント作成を完了するには、以下のリンクをクリックしてパスワードを設定してください。",
			"このリンクの有効期限は 10 分です。リンクをクリックできない場合は、コピーしてブラウザーのアドレスバーに貼り付けてください。"},
		{"pl", "Aktywuj konto", "Aktywuj konto", "Dzień dobry,",
			"Aby dokończyć zakładanie konta w Acme Portal, kliknij poniższy link i wybierz hasło:",
			"Link wygaśnie za 10 minut. Jeśli nie możesz go kliknąć, skopiuj go i wklej w pasku adresu przeglądarki."},
		{"pt-BR", "Ative sua conta", "Ativar conta", "Olá,",
			"Para terminar de criar sua conta no Acme Portal, clique no link abaixo e escolha uma senha:",
			"O link expira em 10 minutos. Se tiver problemas para clicar nele, copie e cole o endereço no seu navegador."}, //nolint:misspell // the pt-BR text: "problemas" is Portuguese, not a misspelling of "problems"
		{"ru", "Активируйте аккаунт", "Активировать аккаунт", "Здравствуйте!",
			"Чтобы завершить создание аккаунта в Acme Portal, перейдите по ссылке ниже и задайте пароль:",
			"Срок действия ссылки истечет через 10 минут. Если ссылка не открывается, скопируйте ее и вставьте в адресную строку браузера."},
		{"sw", "Wezesha akaunti yako", "Wezesha akaunti", "Habari,",
			"Ili kukamilisha kufungua akaunti yako ya Acme Portal, bofya kiungo kilicho hapa chini na uchague nenosiri:",
			"Muda wa kutumia kiungo hiki utaisha ndani ya dakika 10. Ikiwa unapata shida kukibofya, kinakili na ukibandike kwenye kivinjari chako cha wavuti."},
		// Korean opens "안녕하세요." where English opens "Hello," (#664 decision 3).
		{"ko", "계정을 활성화하세요", "계정 활성화", "안녕하세요.",
			"Acme Portal 계정 만들기를 완료하려면 아래 링크를 클릭하고 비밀번호를 설정하세요.",
			"이 링크는 10분 후에 만료됩니다. 링크를 클릭할 수 없다면 링크를 복사하여 웹 브라우저의 주소 표시줄에 붙여 넣으세요."},
		// Hindi opens "नमस्ते," where English opens "Hello," (#670 decision 6).
		{"hi", "अपना खाता सक्रिय करें", "खाता सक्रिय करें", "नमस्ते,",
			"अपना Acme Portal खाता बनाना पूरा करने के लिए, नीचे दिए गए लिंक पर क्लिक करें और एक पासवर्ड चुनें:",
			"यह लिंक 10 मिनट में समाप्त हो जाएगा। अगर लिंक पर क्लिक करने में दिक्कत हो, तो इसे कॉपी करके अपने वेब ब्राउज़र में पेस्ट करें।"},
		// Simplified Chinese opens "您好：" where English opens "Hello," (#663 decision 5).
		{"zh-Hans", "激活您的账户", "激活账户", "您好：",
			"要完成 Acme Portal 账户的创建，请点击下面的链接并设置密码：",
			"该链接将在10分钟后过期。如果无法点击链接，请将其复制并粘贴到浏览器的地址栏中。"},
		// Arabic opens "مرحبًا،" where English opens "Hello," and says how long the link lasts after خلال,
		// each value set apart in a span of its direction (#667 decisions 4 and 8).
		{"ar", "تفعيل حسابك", "تفعيل الحساب", "مرحبًا،",
			`لإكمال إنشاء حسابك في <span dir="ltr">Acme Portal</span>، يرجى الضغط على الرابط أدناه واختيار كلمة المرور:`,
			`تنتهي صلاحية الرابط خلال <span dir="rtl">10 دقائق</span>. إذا تعذر فتحه بالضغط عليه، يمكن نسخه ولصقه في متصفح الويب.`},
	} {
		t.Run(tc.lang, func(t *testing.T) {
			assert.Equal(t, tc.button, email.BuiltIn[tc.lang].ButtonLabel)
			subject, body := renderedIn(t, email, tc.lang, values)
			assert.Equal(t, tc.subject, subject)
			assert.True(t, strings.HasPrefix(body, "<p>"+tc.greeting+"</p>\n"), body)
			assert.Contains(t, body, "<p>"+tc.sentence+"</p>\n")
			assert.Contains(t, body, ">"+tc.button+"</a>", "the button is labelled")
			assert.Contains(t, body, "<p>"+writtenLink(tc.lang)+"</p>", "the URL is written out, to copy")
			assert.Contains(t, body, "<p>"+tc.expiry+"</p>\n")
			assert.Contains(t, body, signature(tc.lang), "signed with the app name")
		})
	}
}

// The welcome email: its subject, its button and its first two sentences.
func TestWelcome_InEachLanguage(t *testing.T) {
	email := builtInByID(t, "welcome")
	for _, tc := range []struct {
		lang, subject, button, first, second string
	}{
		{"en", "Welcome!", "Sign in", "Congratulations! Your account has been created.", "You can sign in by clicking the link below:"},
		{"de", "Willkommen!", "Anmelden", "Ihr Konto wurde erstellt.", "Über diesen Link können Sie sich anmelden:"},
		{"es", "¡Te damos la bienvenida!", "Iniciar sesión", "¡Tu cuenta ya está creada!", "Puedes iniciar sesión desde este enlace:"},
		{"fr", "Bienvenue\u00a0!", "Se connecter", "Bienvenue\u00a0! Votre compte a été créé.",
			"Pour vous connecter, cliquez sur le lien ci-dessous\u00a0:"},
		{"id", "Selamat datang!", "Masuk", "Selamat! Akun Anda telah dibuat.", "Anda dapat masuk melalui tautan di bawah ini:"},
		{"it", "Ti diamo il benvenuto!", "Accedi", "Il tuo account è stato creato.", "Puoi accedere aprendo questo link:"},
		{"ja", "ようこそ！", "ログイン", "アカウントが作成されました。", "以下のリンクからログインできます。"},
		{"pl", "Witamy!", "Zaloguj się", "Gratulacje! Twoje konto zostało utworzone.", "Możesz się zalogować, klikając poniższy link:"},
		{"pt-BR", "Bem-vindo(a)!", "Entrar", "Parabéns! Sua conta foi criada.", "Você pode entrar clicando no link abaixo:"},
		{"ru", "Добро пожаловать!", "Войти", "Поздравляем! Ваш аккаунт создан.", "Войти можно по ссылке ниже:"},
		{"sw", "Karibu!", "Ingia", "Hongera! Akaunti yako imefunguliwa.", "Unaweza kuingia kwa kubofya kiungo kilicho hapa chini:"},
		{"ko", "환영합니다!", "로그인", "축하합니다! 계정이 만들어졌습니다.", "아래 링크를 클릭하여 로그인할 수 있습니다."},
		{"hi", "स्वागत है!", "लॉग इन करें", "बधाई हो! आपका खाता बना दिया गया है।", "नीचे दिए गए लिंक पर क्लिक करके लॉग इन करें:"},
		{"zh-Hans", "欢迎！", "登录", "恭喜！您的账户已创建。", "您可以点击下面的链接登录："},
		{"ar", "مرحبًا بك!", "تسجيل الدخول", "تهانينا! تم إنشاء حسابك.", "يمكنك تسجيل الدخول عبر الرابط أدناه:"},
	} {
		t.Run(tc.lang, func(t *testing.T) {
			assert.Equal(t, tc.button, email.BuiltIn[tc.lang].ButtonLabel)
			subject, body := renderedIn(t, email, tc.lang, testValues)
			assert.Equal(t, tc.subject, subject)
			assert.True(t, strings.HasPrefix(body, "<p>"+tc.first+"</p>\n<p>"+tc.second+"</p>\n"), body)
			assert.Contains(t, body, ">"+tc.button+"</a>", "the button is labelled")
			assert.Contains(t, body, "<p>"+writtenLink(tc.lang)+"</p>", "the URL is written out, to copy")
			assert.Contains(t, body, signature(tc.lang), "signed with the app name")
		})
	}
}

// Welcome.BuiltInNoLink is built word-for-word from each language's opening paragraph and
// sign-off in Welcome.BuiltIn, with the same subject and no button label, and renders cleanly
// with no link or button when Values.Link is empty (#1277).
func TestWelcome_BuiltInNoLink_InEachLanguage(t *testing.T) {
	email := builtInByID(t, "welcome")
	require.Len(t, email.BuiltInNoLink, len(builtInLanguages))
	noLinkValues := Values{AppName: testValues.AppName}
	linkless := email.ForValues(noLinkValues)
	for _, lang := range builtInLanguages {
		t.Run(lang, func(t *testing.T) {
			full := email.BuiltIn[lang]
			noLink, ok := email.BuiltInNoLink[lang]
			require.True(t, ok)
			assert.Equal(t, full.Subject, noLink.Subject)
			assert.Empty(t, noLink.ButtonLabel)
			paragraphs := strings.Split(full.Body, "\n\n")
			require.GreaterOrEqual(t, len(paragraphs), 2)
			wantBody := paragraphs[0] + "\n\n" + paragraphs[len(paragraphs)-1]
			assert.Equal(t, wantBody, noLink.Body, "BuiltInNoLink must equal opening paragraph + sign-off verbatim")
			assert.Empty(t, linkless.Check(noLink))
			rendered, err := linkless.Render(lang, noLink, noLinkValues, testLook)
			require.NoError(t, err)
			assert.Equal(t, full.Subject, rendered.Subject)
			assert.NotContains(t, string(rendered.Body), "<a ")
			assert.NotContains(t, string(rendered.Body), "<table")
			assert.NotContains(t, string(rendered.Body), "{{")
			assert.Contains(t, string(rendered.Body), signature(lang))
		})
	}
}

// The notice that the address already has an account: its subject, the sentence that says no
// account was created, and the one that ends with the link to reset the password.
func TestRegistrationExistingAccount_InEachLanguage(t *testing.T) {
	email := builtInByID(t, "registration_existing_account")
	for _, tc := range []struct {
		lang, subject, greeting, sentence, linkSentence string
	}{
		{"en", "You already have an account", "Hello,",
			"Someone, possibly you, tried to create a new Acme Portal account with this email address. This address already has an account, so no new account was created.",
			"If it was you, sign in with your existing account. If you don't remember your password, you can reset it here: "},
		{"de", "Sie haben bereits ein Konto", "Guten Tag,",
			"jemand hat versucht, mit dieser E-Mail-Adresse ein neues Konto bei Acme Portal zu erstellen. Möglicherweise waren Sie das selbst. Für diese Adresse gibt es bereits ein Konto. Daher wurde kein neues Konto erstellt.",
			"Falls Sie die Anfrage gestellt haben, melden Sie sich mit Ihrem bestehenden Konto an. Wenn Sie Ihr Passwort vergessen haben, können Sie es hier zurücksetzen: "},
		{"es", "Ya tienes una cuenta", "Hola:",
			"Alguien, quizá tú, ha intentado crear una cuenta de Acme Portal con esta dirección de correo electrónico. La dirección ya tiene una cuenta, por lo que no se ha creado otra.",
			"Si has sido tú, inicia sesión con tu cuenta existente. Si no recuerdas tu contraseña, puedes restablecerla aquí: "},
		{"fr", "Vous avez déjà un compte", "Bonjour,",
			"Une personne, peut-être vous, a essayé de créer un compte Acme Portal avec cette adresse e-mail. Cette adresse correspond déjà à un compte. Aucun nouveau compte n’a donc été créé.",
			"Si c’était vous, connectez-vous à votre compte existant. Si vous avez oublié votre mot de passe, vous pouvez le réinitialiser ici\u00a0: "}, //nolint:misspell // the fr text: "existant" is French, not a misspelling of "existent"
		{"id", "Anda sudah memiliki akun", "Halo,",
			"Seseorang, mungkin Anda sendiri, mencoba membuat akun Acme Portal baru dengan alamat email ini. Alamat ini sudah memiliki akun, jadi tidak ada akun baru yang dibuat.",
			"Jika itu Anda, masuklah dengan akun Anda yang sudah ada. Jika Anda lupa kata sandi, Anda dapat mengatur ulangnya di sini: "},
		{"it", "Hai già un account", "Ciao,",
			"Qualcuno, forse tu, ha provato a creare un nuovo account Acme Portal con questo indirizzo email. L'indirizzo ha già un account, quindi non ne è stato creato uno nuovo.",
			"Se hai fatto tu la richiesta, accedi con il tuo account esistente. Se non ricordi la password, puoi reimpostarla qui: "},
		{"ja", "アカウントはすでに存在します",
			"どなたか（ご本人かもしれません）が、このメールアドレスで Acme Portal の新しいアカウントを作成しようとしました。このアドレスにはすでにアカウントがあるため、新しいアカウントは作成されていません。",
			"どなたか（ご本人かもしれません）が、このメールアドレスで Acme Portal の新しいアカウントを作成しようとしました。このアドレスにはすでにアカウントがあるため、新しいアカウントは作成されていません。",
			"ご本人の場合は、既存のアカウントでログインしてください。パスワードを忘れた場合は、こちらからリセットできます："},
		{"pl", "Masz już konto", "Dzień dobry,",
			"Próbowano założyć nowe konto w Acme Portal z użyciem tego adresu e-mail, być może z Twojej inicjatywy. Ten adres ma już konto, więc nie utworzono nowego.", //nolint:misspell // "nowe" is Polish, not a misspelling of "now"
			"Jeśli to Ty, zaloguj się na istniejące konto. Jeśli nie pamiętasz hasła, możesz je zresetować tutaj: "},
		{"pt-BR", "Você já tem uma conta", "Olá,",
			"Alguém, possivelmente você, tentou criar uma nova conta no Acme Portal com este endereço de e-mail. Este endereço já tem uma conta, então nenhuma conta nova foi criada.",
			"Se foi você, entre com sua conta existente. Se não se lembra da sua senha, pode redefini-la aqui: "},
		{"ru", "У вас уже есть аккаунт", "Здравствуйте!",
			"Кто-то, возможно вы, попытался создать новый аккаунт в Acme Portal с этим адресом электронной почты. С этим адресом уже связан аккаунт, поэтому новый аккаунт не создан.",
			"Если это были вы, войдите в существующий аккаунт. Если вы не помните пароль, его можно сбросить здесь: "},
		{"sw", "Tayari una akaunti", "Habari,",
			"Mtu fulani, pengine wewe, alijaribu kufungua akaunti mpya ya Acme Portal kwa kutumia anwani hii ya barua pepe. Anwani hii tayari ina akaunti, kwa hivyo hakuna akaunti mpya iliyofunguliwa.",
			"Ikiwa ni wewe, ingia kwa kutumia akaunti yako iliyopo. Ikiwa hukumbuki nenosiri lako, unaweza kuliweka upya hapa: "},
		{"ko", "이미 계정이 있습니다", "안녕하세요.",
			"본인 또는 다른 누군가가 이 이메일 주소로 새 Acme Portal 계정을 만들려고 했습니다. 이 주소에는 이미 계정이 있으므로 새 계정은 만들어지지 않았습니다.",
			"본인이라면 기존 계정으로 로그인하세요. 비밀번호가 기억나지 않으면 여기에서 재설정할 수 있습니다: "},
		{"hi", "आपका खाता पहले से मौजूद है", "नमस्ते,",
			"किसी ने, शायद आपने, इस ईमेल पते से एक नया Acme Portal खाता बनाने की कोशिश की। इस पते का खाता पहले से मौजूद है, इसलिए कोई नया खाता नहीं बनाया गया।",
			"अगर यह आपने किया था, तो अपने मौजूदा खाते से लॉग इन करें। अगर पासवर्ड याद नहीं है, तो उसे यहां रीसेट किया जा सकता है: "},
		{"zh-Hans", "您已有账户", "您好：",
			"有人（可能是您本人）尝试使用此电子邮件地址创建新的 Acme Portal 账户。此地址已有账户，因此未创建新账户。",
			"如果是您本人，请使用现有账户登录。如果您忘记了密码，可以在此重置："},
		{"ar", "لديك حساب بالفعل", "مرحبًا،",
			`جرت محاولة لإنشاء حساب جديد في <span dir="ltr">Acme Portal</span> بعنوان البريد الإلكتروني هذا، وربما كانت المحاولة منك. لهذا العنوان حساب بالفعل، لذا لم يتم إنشاء حساب جديد.`,
			"إذا كان ذلك منك، يرجى تسجيل الدخول بحسابك الحالي. وإذا نسيت كلمة المرور، يمكنك إعادة تعيينها هنا: "},
	} {
		t.Run(tc.lang, func(t *testing.T) {
			assert.Empty(t, email.BuiltIn[tc.lang].ButtonLabel, "the notice has no button")
			subject, body := renderedIn(t, email, tc.lang, testValues)
			assert.Equal(t, tc.subject, subject)
			assert.True(t, strings.HasPrefix(body, "<p>"+tc.greeting+"</p>\n"), body)
			assert.Contains(t, body, "<p>"+tc.sentence+"</p>\n")
			assert.Contains(t, body, "<p>"+tc.linkSentence+writtenLink(tc.lang)+"</p>\n")
			assert.NotContains(t, body, "<table", "no button")
		})
	}
}

// The setup email of a user an administrator created: its subject, which names the app, its button,
// its greeting, and the bold sentence that says how long the link works, reading the lifetime.
func TestNewUserSetup_InEachLanguage(t *testing.T) {
	email := builtInByID(t, "new_user_setup")
	values := testValues
	values.Expiry = 48 * time.Hour // not the 24 hours the text used to say
	for _, tc := range []struct {
		lang, subject, button, greeting, sentence, lasts string
	}{
		{"en", "Acme Portal - create a password for your new account", "Create password", "Hello Ana,",
			"You can create your password by clicking the link below:", "The link works for 48 hours. If it has expired,"},
		{"de", "Acme Portal – Passwort für Ihr neues Konto festlegen", "Passwort festlegen", "Guten Tag Ana,",
			"öffnen Sie diesen Link, um Ihr Passwort festzulegen:", "Der Link ist 48 Stunden gültig. Falls er abgelaufen ist,"},
		{"es", "Acme Portal - crea una contraseña para tu nueva cuenta", "Crear contraseña", "Hola, Ana:",
			"Para crear tu contraseña, abre este enlace:", "El enlace es válido durante 48 horas. Si ha caducado,"},
		{"fr", "Acme Portal - créez un mot de passe pour votre nouveau compte", "Créer le mot de passe", "Bonjour Ana,",
			"Pour créer votre mot de passe, cliquez sur le lien ci-dessous\u00a0:", "Le lien est valable 48 heures. S’il a expiré,"},
		{"id", "Acme Portal - buat kata sandi untuk akun baru Anda", "Buat kata sandi", "Halo Ana,",
			"Anda dapat membuat kata sandi Anda melalui tautan di bawah ini:", "Tautan ini berlaku selama 48 jam. Jika sudah kedaluwarsa,"},
		{"it", "Acme Portal - crea una password per il tuo nuovo account", "Crea la password", "Ciao Ana,",
			"Per creare la tua password, apri questo link:", "Il link è valido per 48 ore. Se è scaduto,"},
		{"ja", "【Acme Portal】新しいアカウントのパスワードを作成してください", "パスワードを作成", "Ana 様",
			"以下のリンクから、パスワードを作成できます。", "このリンクの有効期間は 48 時間です。期限が切れている場合は、"},
		{"pl", "Acme Portal – utwórz hasło do nowego konta", "Utwórz hasło", "Dzień dobry Ana,",
			"Aby utworzyć hasło, kliknij poniższy link:", "Link jest ważny przez 48 godzin. Jeśli wygasł,"},
		{"pt-BR", "Acme Portal - crie uma senha para sua nova conta", "Criar senha", "Olá Ana,",
			"Você pode criar sua senha clicando no link abaixo:", "O link funciona por 48 horas. Se ele tiver expirado,"},
		{"ru", "Acme Portal — создайте пароль для нового аккаунта", "Создать пароль", "Здравствуйте, Ana!",
			"Чтобы создать пароль, перейдите по ссылке ниже:", "Ссылка действует 48 часов. Если срок ее действия истек,"},
		{"sw", "Acme Portal - tengeneza nenosiri la akaunti yako mpya", "Tengeneza nenosiri", "Habari Ana,",
			"Unaweza kutengeneza nenosiri lako kwa kubofya kiungo kilicho hapa chini:", "Kiungo hiki kinatumika kwa muda wa saa 48. Ikiwa muda wake umekwisha,"},
		{"ko", "Acme Portal - 새 계정의 비밀번호를 만드세요", "비밀번호 만들기", "Ana 님, 안녕하세요.",
			"아래 링크를 클릭하여 비밀번호를 만들 수 있습니다.", "이 링크는 48시간 동안 유효합니다. 링크가 만료되었다면"},
		{"hi", "Acme Portal - अपने नए खाते के लिए पासवर्ड बनाएं", "पासवर्ड बनाएं", "नमस्ते Ana,",
			"अपना पासवर्ड बनाने के लिए नीचे दिए गए लिंक पर क्लिक करें:", "यह लिंक 48 घंटे तक काम करेगा। अगर यह समाप्त हो गया है,"},
		{"zh-Hans", "【Acme Portal】为您的新账户创建密码", "创建密码", "Ana，您好：",
			"您可以点击下面的链接创建密码：", "该链接的有效期为48小时。如果链接已过期，"},
		{"ar", "إنشاء كلمة مرور لحسابك الجديد في " + lri + "Acme Portal" + pdi, "إنشاء كلمة المرور", `مرحبًا <span dir="ltr">Ana</span>،`,
			"يمكنك إنشاء كلمة المرور عبر الرابط أدناه:", `تنتهي صلاحية الرابط خلال <span dir="rtl">48 ساعة</span>. إذا انتهت صلاحيته،`},
	} {
		t.Run(tc.lang, func(t *testing.T) {
			assert.Equal(t, tc.button, email.BuiltIn[tc.lang].ButtonLabel)
			subject, body := renderedIn(t, email, tc.lang, values)
			assert.Equal(t, tc.subject, subject)
			assert.True(t, strings.HasPrefix(body, "<p>"+tc.greeting+"</p>\n"), body)
			assert.Contains(t, body, "<p>"+tc.sentence+"</p>\n")
			assert.Contains(t, body, ">"+tc.button+"</a>", "the button is labelled")
			assert.Contains(t, body, "<p>"+writtenLink(tc.lang)+"</p>", "the URL is written out, to copy")
			assert.Contains(t, body, "<p><strong>"+tc.lasts, "the lifetime sentence stays bold")
			assert.Contains(t, body, signature(tc.lang), "signed with the app name")
		})
	}
}

// The verification code: its subject, which holds the code, its greeting, the code in its box, and
// the sentence that says how long the code lasts (code-only, no link, #1277).
func TestVerificationCode_InEachLanguage(t *testing.T) {
	email := builtInByID(t, "verification_code")
	assert.Equal(t, []Placeholder{
		{Name: AppName}, {Name: Name}, {Name: Code, Required: true}, {Name: Expiry},
	}, email.Placeholders)
	assert.Equal(t, Problems{{Field: FieldBody, Rule: RuleUnknownPlaceholder, Placeholder: Link}},
		email.Check(Text{Subject: "Code {{code}}", Body: "Code: {{code}} at {{link}}"}))

	values := testValues
	values.Link = ""
	values.Expiry = 10 * time.Minute
	for _, tc := range []struct {
		lang, subject, greeting, sentence, expiry string
	}{
		{"en", "Email verification - code 482915", "Hello Ana,", "This is your email verification code:",
			"The code expires in 10 minutes."},
		{"de", "E-Mail-Bestätigung – Code 482915", "Guten Tag Ana,", "mit diesem Code können Sie Ihre E-Mail-Adresse bestätigen:",
			"Der Code läuft nach 10 Minuten ab."},
		{"es", "Verificación del correo - código 482915", "Hola, Ana:", "Este es tu código de verificación del correo electrónico:",
			"El código caduca en 10 minutos."},
		{"fr", "Vérification de l’adresse e-mail - code 482915", "Bonjour Ana,", "Voici votre code de vérification de l’adresse e-mail\u00a0:",
			"Le code expire dans 10 minutes."},
		{"id", "Verifikasi email - kode 482915", "Halo Ana,", "Ini kode verifikasi email Anda:",
			"Kode ini kedaluwarsa dalam 10 menit."},
		{"it", "Verifica email - codice 482915", "Ciao Ana,", "Ecco il tuo codice di verifica dell'indirizzo email:",
			"Il codice scade tra 10 minuti."},
		{"ja", "メールアドレスの確認コード：482915", "Ana 様", "メールアドレスの確認コードは次のとおりです。",
			"このコードの有効期限は 10 分です。"},
		{"pl", "Weryfikacja adresu e-mail – kod 482915", "Dzień dobry Ana,", "Oto Twój kod weryfikacyjny adresu e-mail:",
			"Kod wygaśnie za 10 minut."},
		{"pt-BR", "Verificação de e-mail - código 482915", "Olá Ana,", "Este é o seu código de verificação de e-mail:",
			"O código expira em 10 minutos."},
		{"ru", "Подтверждение адреса электронной почты — код 482915", "Здравствуйте, Ana!", "Ваш код подтверждения адреса электронной почты:",
			"Срок действия кода истечет через 10 минут."},
		{"sw", "Uthibitishaji wa barua pepe - msimbo 482915", "Habari Ana,", "Huu ni msimbo wako wa uthibitishaji wa barua pepe:",
			"Muda wa kutumia msimbo huu utaisha ndani ya dakika 10."},
		{"ko", "이메일 주소 확인 - 코드 482915", "Ana 님, 안녕하세요.", "이메일 주소 확인 코드는 다음과 같습니다.",
			"이 코드는 10분 후에 만료됩니다."},
		{"hi", "ईमेल पते की पुष्टि - कोड 482915", "नमस्ते Ana,", "यह आपके ईमेल पते का पुष्टि कोड है:",
			"यह कोड 10 मिनट में समाप्त हो जाएगा।"},
		{"zh-Hans", "电子邮件地址验证码：482915", "Ana，您好：", "您的电子邮件地址验证码是：",
			"该验证码将在10分钟后过期。"},
		{"ar", "التحقق من البريد الإلكتروني - الرمز " + lri + "482915" + pdi, `مرحبًا <span dir="ltr">Ana</span>،`,
			"هذا هو رمز التحقق من بريدك الإلكتروني:", `تنتهي صلاحية الرمز خلال <span dir="rtl">10 دقائق</span>.`},
	} {
		t.Run(tc.lang, func(t *testing.T) {
			assert.Empty(t, email.BuiltIn[tc.lang].ButtonLabel, "the email has no button")
			subject, body := renderedIn(t, email, tc.lang, values)
			assert.Equal(t, tc.subject, subject)
			assert.True(t, strings.HasPrefix(body, "<p>"+tc.greeting+"</p>\n<p>"+tc.sentence+"</p>\n<p "), body)
			assert.Contains(t, body, `text-align: center;">482915</p>`, "the code is boxed")
			assert.Contains(t, body, "<p>"+tc.expiry+"</p>\n")
			assert.NotContains(t, body, "<a ", "verification_code must be code-only with no link")
			assert.Contains(t, body, signature(tc.lang), "signed with the app name")
		})
	}
}

// The test email: its subject, which names the app, its two sentences, and the sign-off of a
// language whose emails all close with one, as Polish's do with "Pozdrawiamy" and the app name.
func TestTestEmail_InEachLanguage(t *testing.T) {
	email := builtInByID(t, "test")
	for _, tc := range []struct {
		lang, subject, first, second, signOff string
	}{
		{"en", "Acme Portal - test email", "This is a test email from Acme Portal.",
			"It was sent from the email settings to check that email can be sent. If you can read it, there is nothing else to do.", ""},
		{"de", "Acme Portal – Test-E-Mail", "Dies ist eine Test-E-Mail von Acme Portal.",
			"Sie wurde aus den E-Mail-Einstellungen gesendet, um zu prüfen, ob E-Mails versendet werden können. Wenn Sie sie lesen können, ist nichts weiter zu tun.", ""},
		{"es", "Acme Portal - correo de prueba", "Este es un correo de prueba enviado por Acme Portal.",
			"Se envió desde la configuración de correo para comprobar que se pueden enviar correos. Si puedes leerlo, no tienes que hacer nada más.", ""},
		{"fr", "Acme Portal - e-mail de test", "Ceci est un e-mail de test envoyé par Acme Portal.",
			"Il a été envoyé depuis les paramètres des e-mails pour vérifier que l’envoi d’e-mails fonctionne. Si vous pouvez le lire, vous n’avez rien d’autre à faire.", ""},
		{"id", "Acme Portal - email uji", "Ini adalah email uji dari Acme Portal.",
			"Email ini dikirim dari pengaturan email untuk memeriksa bahwa email dapat dikirim. Jika Anda dapat membacanya, tidak ada lagi yang perlu dilakukan.", ""},
		{"it", "Acme Portal - email di prova", "Questa è un'email di prova inviata da Acme Portal.",
			"È stata inviata dalle impostazioni email per verificare che l'invio delle email funzioni. Se riesci a leggerla, non devi fare altro.", ""},
		{"ja", "【Acme Portal】テストメール", "これは Acme Portal からのテストメールです。",
			"メールを送信できるかを確認するため、メール設定から送信されました。このメールが読めれば、ほかに行うことはありません。", ""},
		{"pl", "Acme Portal – testowa wiadomość e-mail", "To jest testowa wiadomość e-mail z Acme Portal.",
			"Została wysłana z ustawień poczty e-mail, aby sprawdzić, czy wysyłanie wiadomości działa. Jeśli możesz ją przeczytać, nie musisz nic więcej robić.",
			"<p>Pozdrawiamy<br>\nAcme Portal</p>\n"},
		{"pt-BR", "Acme Portal - e-mail de teste", "Este é um e-mail de teste enviado por Acme Portal.",
			"Ele foi enviado pelas configurações de e-mail para verificar se o envio de e-mails funciona. Se você consegue lê-lo, não precisa fazer mais nada.", ""},
		{"ru", "Acme Portal — тестовое письмо", "Это тестовое письмо от Acme Portal.",
			"Оно отправлено из настроек электронной почты, чтобы проверить, что письма отправляются. Если вы его читаете, больше ничего делать не нужно.", ""},
		{"sw", "Acme Portal - barua pepe ya majaribio", "Hii ni barua pepe ya majaribio kutoka Acme Portal.",
			"Ilitumwa kutoka kwenye mipangilio ya barua pepe ili kuhakikisha kuwa barua pepe inaweza kutumwa. Ikiwa unaweza kuisoma, hakuna jambo lingine la kufanya.", ""},
		{"ko", "Acme Portal - 테스트 이메일", "Acme Portal에서 보낸 테스트 이메일입니다.",
			"이메일을 보낼 수 있는지 점검하려고 이메일 설정에서 보냈습니다. 이 이메일을 읽을 수 있다면 더 할 일은 없습니다.", ""},
		{"hi", "Acme Portal - टेस्ट ईमेल", "यह Acme Portal से भेजा गया एक टेस्ट ईमेल है।",
			"इसे ईमेल सेटिंग से यह जांचने के लिए भेजा गया था कि ईमेल भेजा जा सकता है। अगर आपको यह ईमेल दिख रहा है, तो और कुछ करने की ज़रूरत नहीं है।", ""},
		{"zh-Hans", "【Acme Portal】测试邮件", "这是一封来自 Acme Portal 的测试邮件。",
			"它是从电子邮件设置中发送的，用于检查能否发送邮件。如果您能阅读此邮件，则无需进行其他操作。", ""},
		// Arabic's subject begins with an Arabic letter, so a mail client that guesses its direction
		// from its first letter reads it right to left (#667 decision 10).
		{"ar", "رسالة تجريبية من " + lri + "Acme Portal" + pdi, `هذه رسالة تجريبية من <span dir="ltr">Acme Portal</span>.`,
			"تم إرسالها من إعدادات البريد الإلكتروني للتحقق من إمكانية إرسال البريد الإلكتروني. إذا أمكنك قراءتها، فلا حاجة إلى أي إجراء آخر.", ""},
	} {
		t.Run(tc.lang, func(t *testing.T) {
			subject, body := renderedIn(t, email, tc.lang, testValues)
			assert.Equal(t, tc.subject, subject)
			assert.Equal(t, "<p>"+tc.first+"</p>\n<p>"+tc.second+"</p>\n"+tc.signOff, body)
		})
	}
}
