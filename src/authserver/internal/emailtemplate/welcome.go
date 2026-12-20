package emailtemplate

// Welcome is the email registration without verification sends the account it created: a link to
// sign in, as the brand's button and as the URL to copy.
var Welcome = &Email{
	ID: "welcome",
	Placeholders: []Placeholder{
		{Name: AppName}, {Name: Link}, {Name: Button},
	},
	BuiltIn: map[string]Text{
		"en": {
			Subject:     "Welcome!",
			ButtonLabel: "Sign in",
			Body: `Congratulations! Your account has been created.

You can sign in by clicking the link below:

{{button}}

{{link}}

If you have trouble clicking the link, you can copy and paste it into your web browser.

Best regards,
{{app_name}}`,
		},
		"ar": {
			Subject:     "مرحبًا بك!",
			ButtonLabel: "تسجيل الدخول",
			Body: `تهانينا! تم إنشاء حسابك.

يمكنك تسجيل الدخول عبر الرابط أدناه:

{{button}}

{{link}}

إذا تعذر فتح الرابط بالضغط عليه، يمكن نسخه ولصقه في متصفح الويب.

مع أطيب التحيات،
{{app_name}}`,
		},
		"de": {
			Subject:     "Willkommen!",
			ButtonLabel: "Anmelden",
			Body: `Ihr Konto wurde erstellt.

Über diesen Link können Sie sich anmelden:

{{button}}

{{link}}

Falls sich der Link nicht öffnen lässt, kopieren Sie ihn und fügen Sie ihn in die Adresszeile Ihres Browsers ein.

Mit freundlichen Grüßen
{{app_name}}`,
		},
		"es": {
			Subject:     "¡Te damos la bienvenida!",
			ButtonLabel: "Iniciar sesión",
			Body: `¡Tu cuenta ya está creada!

Puedes iniciar sesión desde este enlace:

{{button}}

{{link}}

Si no puedes abrirlo, copia y pega la dirección en tu navegador.

Un saludo,
{{app_name}}`,
		},
		"fr": {
			Subject:     "Bienvenue !",
			ButtonLabel: "Se connecter",
			Body: "Bienvenue ! Votre compte a été créé.\n\n" +
				"Pour vous connecter, cliquez sur le lien ci-dessous :\n\n" +
				"{{button}}\n\n" +
				"{{link}}\n\n" +
				"Si le lien ne s’ouvre pas, copiez-le et collez-le dans votre navigateur.\n\n" +
				"Cordialement,\n" +
				"{{app_name}}",
		},
		"hi": {
			Subject:     "स्वागत है!",
			ButtonLabel: "लॉग इन करें",
			Body: `बधाई हो! आपका खाता बना दिया गया है।

नीचे दिए गए लिंक पर क्लिक करके लॉग इन करें:

{{button}}

{{link}}

अगर लिंक पर क्लिक करने में दिक्कत हो, तो इसे कॉपी करके अपने वेब ब्राउज़र में पेस्ट करें।

धन्यवाद,
{{app_name}}`,
		},
		"id": {
			Subject:     "Selamat datang!",
			ButtonLabel: "Masuk",
			Body: `Selamat! Akun Anda telah dibuat.

Anda dapat masuk melalui tautan di bawah ini:

{{button}}

{{link}}

Jika tautan tidak dapat dibuka, salin dan tempel tautan tersebut ke browser Anda.

Salam,
{{app_name}}`,
		},
		"it": {
			Subject:     "Ti diamo il benvenuto!",
			ButtonLabel: "Accedi",
			Body: `Il tuo account è stato creato.

Puoi accedere aprendo questo link:

{{button}}

{{link}}

Se non riesci ad aprire il link, copialo e incollalo nel browser.

Un saluto,
{{app_name}}`,
		},
		"ja": {
			Subject:     "ようこそ！",
			ButtonLabel: "ログイン",
			Body: `アカウントが作成されました。

以下のリンクからログインできます。

{{button}}

{{link}}

リンクをクリックできない場合は、コピーしてブラウザーのアドレスバーに貼り付けてください。

{{app_name}}`,
		},
		"ko": {
			Subject:     "환영합니다!",
			ButtonLabel: "로그인",
			Body: `축하합니다! 계정이 만들어졌습니다.

아래 링크를 클릭하여 로그인할 수 있습니다.

{{button}}

{{link}}

링크를 클릭할 수 없다면 링크를 복사하여 웹 브라우저의 주소 표시줄에 붙여 넣으세요.

감사합니다.
{{app_name}}`,
		},
		"pl": {
			Subject:     "Witamy!",
			ButtonLabel: "Zaloguj się",
			Body: `Gratulacje! Twoje konto zostało utworzone.

Możesz się zalogować, klikając poniższy link:

{{button}}

{{link}}

Jeśli nie możesz kliknąć linku, skopiuj go i wklej w pasku adresu przeglądarki.

Pozdrawiamy
{{app_name}}`,
		},
		//nolint:misspell // the pt-BR text: "problemas" is Portuguese, not a misspelling of "problems"
		"pt-BR": {
			Subject:     "Bem-vindo(a)!",
			ButtonLabel: "Entrar",
			Body: `Parabéns! Sua conta foi criada.

Você pode entrar clicando no link abaixo:

{{button}}

{{link}}

Se tiver problemas para clicar no link, copie e cole o endereço no seu navegador.

Atenciosamente,
{{app_name}}`,
		},
		"ru": {
			Subject:     "Добро пожаловать!",
			ButtonLabel: "Войти",
			Body: `Поздравляем! Ваш аккаунт создан.

Войти можно по ссылке ниже:

{{button}}

{{link}}

Если ссылка не открывается, скопируйте ее и вставьте в адресную строку браузера.

С уважением,
{{app_name}}`,
		},
		"sw": {
			Subject:     "Karibu!",
			ButtonLabel: "Ingia",
			Body: "Hongera! Akaunti yako imefunguliwa.\n\n" +
				"Unaweza kuingia kwa kubofya kiungo kilicho hapa chini:\n\n" +
				"{{button}}\n\n" +
				"{{link}}\n\n" +
				"Ikiwa unapata shida kubofya kiungo hiki, unaweza kukinakili na kukibandika kwenye kivinjari chako cha wavuti.\n\n" +
				"Kwa heshima,\n{{app_name}}",
		},
		"zh-Hans": {
			Subject:     "欢迎！",
			ButtonLabel: "登录",
			Body: `恭喜！您的账户已创建。

您可以点击下面的链接登录：

{{button}}

{{link}}

如果无法点击链接，请将其复制并粘贴到浏览器的地址栏中。

{{app_name}}`,
		},
	},
	BuiltInNoLink: map[string]Text{
		"en": {
			Subject: "Welcome!",
			Body: `Congratulations! Your account has been created.

Best regards,
{{app_name}}`,
		},
		"ar": {
			Subject: "مرحبًا بك!",
			Body: `تهانينا! تم إنشاء حسابك.

مع أطيب التحيات،
{{app_name}}`,
		},
		"de": {
			Subject: "Willkommen!",
			Body: `Ihr Konto wurde erstellt.

Mit freundlichen Grüßen
{{app_name}}`,
		},
		"es": {
			Subject: "¡Te damos la bienvenida!",
			Body: `¡Tu cuenta ya está creada!

Un saludo,
{{app_name}}`,
		},
		"fr": {
			Subject: "Bienvenue\u00a0!",
			Body:    "Bienvenue\u00a0! Votre compte a été créé.\n\nCordialement,\n{{app_name}}",
		},
		"hi": {
			Subject: "स्वागत है!",
			Body: `बधाई हो! आपका खाता बना दिया गया है।

धन्यवाद,
{{app_name}}`,
		},
		"id": {
			Subject: "Selamat datang!",
			Body: `Selamat! Akun Anda telah dibuat.

Salam,
{{app_name}}`,
		},
		"it": {
			Subject: "Ti diamo il benvenuto!",
			Body: `Il tuo account è stato creato.

Un saluto,
{{app_name}}`,
		},
		"ja": {
			Subject: "ようこそ！",
			Body: `アカウントが作成されました。

{{app_name}}`,
		},
		"ko": {
			Subject: "환영합니다!",
			Body: `축하합니다! 계정이 만들어졌습니다.

감사합니다.
{{app_name}}`,
		},
		"pl": {
			Subject: "Witamy!",
			Body: `Gratulacje! Twoje konto zostało utworzone.

Pozdrawiamy
{{app_name}}`,
		},
		"pt-BR": {
			Subject: "Bem-vindo(a)!",
			Body: `Parabéns! Sua conta foi criada.

Atenciosamente,
{{app_name}}`,
		},
		"ru": {
			Subject: "Добро пожаловать!",
			Body: `Поздравляем! Ваш аккаунт создан.

С уважением,
{{app_name}}`,
		},
		"sw": {
			Subject: "Karibu!",
			Body:    "Hongera! Akaunti yako imefunguliwa.\n\nKwa heshima,\n{{app_name}}",
		},
		"zh-Hans": {
			Subject: "欢迎！",
			Body: `恭喜！您的账户已创建。

{{app_name}}`,
		},
	},
}
