package emailtemplate

// PasswordChangedByAdministrator tells a user an administrator replaced their password.
var PasswordChangedByAdministrator = &Email{
	ID: "password_changed_by_administrator",
	Placeholders: []Placeholder{
		{Name: AppName}, {Name: Name},
	},
	BuiltIn: map[string]Text{
		"en": {
			Subject: "An administrator changed your password",
			Body: `Hello {{name}},

An administrator changed the password for your {{app_name}} account.

If you asked for this, you don't need to do anything.

**If you weren't expecting it, contact your administrator.** You can also choose a new password with "Forgot your password?" on the sign-in page, then sign in and check your two-factor authentication settings.

Best regards,
{{app_name}}`,
		},
		"ar": {
			Subject: "قام أحد المسؤولين بتغيير كلمة المرور الخاصة بك",
			Body: `مرحبًا {{name}}،

قام أحد المسؤولين بتغيير كلمة المرور لحسابك في {{app_name}}.

إذا كان ذلك بطلب منك، فلا حاجة إلى أي إجراء.

**إذا لم يكن ذلك متوقعًا، يرجى التواصل مع المسؤول.** يمكنك أيضًا اختيار كلمة مرور جديدة عبر "نسيت كلمة المرور؟" في صفحة تسجيل الدخول، ثم تسجيل الدخول ومراجعة إعدادات المصادقة الثنائية.

مع أطيب التحيات،
{{app_name}}`,
		},
		"de": {
			Subject: "Ihr Passwort wurde von der Administration geändert",
			Body: `Guten Tag {{name}},

die Administration hat das Passwort Ihres Kontos bei {{app_name}} geändert.

Falls Sie darum gebeten haben, brauchen Sie nichts zu tun.

**Falls Sie damit nicht gerechnet haben, wenden Sie sich an Ihre Administration.** Sie können auch auf der Anmeldeseite über „Passwort vergessen?“ ein neues Passwort wählen, sich dann anmelden und Ihre Einstellungen zur Zwei-Faktor-Authentifizierung prüfen.

Mit freundlichen Grüßen
{{app_name}}`,
		},
		//nolint:misspell // the es text: "factores" is Spanish, not a misspelling of "factors"
		"es": {
			Subject: "Un administrador ha cambiado tu contraseña",
			Body: `Hola, {{name}}:

Un administrador ha cambiado la contraseña de tu cuenta de {{app_name}}.

Si lo habías pedido, no necesitas hacer nada.

**Si no lo esperabas, contacta con tu administrador.** También puedes elegir una contraseña nueva con «¿Olvidaste tu contraseña?» en la página de inicio de sesión. Después, inicia sesión y revisa la configuración de la autenticación de dos factores.

Un saludo,
{{app_name}}`,
		},
		"fr": {
			Subject: "Un administrateur a modifié votre mot de passe",
			Body: `Bonjour {{name}},

Un administrateur a modifié le mot de passe de votre compte {{app_name}}.

Si vous l’aviez demandé, vous n’avez rien à faire.

**Si vous ne vous y attendiez pas, contactez votre administrateur.** Vous pouvez aussi choisir un nouveau mot de passe avec « Mot de passe oublié ? » sur la page de connexion, puis vous connecter et vérifier vos paramètres d’authentification à deux facteurs.

Cordialement,
{{app_name}}`,
		},
		"hi": {
			Subject: "एक एडमिन ने आपका पासवर्ड बदल दिया है",
			Body: `नमस्ते {{name}},

एक एडमिन ने आपके {{app_name}} खाते का पासवर्ड बदल दिया है।

अगर आपने इसके लिए कहा था, तो कुछ और करने की ज़रूरत नहीं है।

**अगर आपको इसकी उम्मीद नहीं थी, तो अपने एडमिन से संपर्क करें।** लॉग इन पेज पर "पासवर्ड याद नहीं है?" से नया पासवर्ड भी चुना जा सकता है, फिर लॉग इन करके अपनी टू-फ़ैक्टर ऑथेंटिकेशन सेटिंग जांचें।

धन्यवाद,
{{app_name}}`,
		},
		"id": {
			Subject: "Administrator telah mengubah kata sandi Anda",
			Body: `Halo {{name}},

Administrator telah mengubah kata sandi akun {{app_name}} Anda.

Jika Anda yang memintanya, Anda tidak perlu melakukan apa pun.

**Jika Anda tidak mengharapkannya, hubungi administrator Anda.** Anda juga dapat memilih kata sandi baru melalui "Lupa kata sandi?" di halaman masuk, lalu masuk dan periksa pengaturan autentikasi dua faktor Anda.

Salam,
{{app_name}}`,
		},
		"it": {
			Subject: "Un amministratore ha cambiato la tua password",
			Body: `Ciao {{name}},

Un amministratore ha cambiato la password del tuo account {{app_name}}.

Se l'avevi chiesto tu, non devi fare nulla.

**Se non te lo aspettavi, contatta il tuo amministratore.** Puoi anche scegliere una nuova password con «Hai dimenticato la password?» nella pagina di accesso, poi accedere e controllare le impostazioni dell'autenticazione a due fattori.

Un saluto,
{{app_name}}`,
		},
		"ja": {
			Subject: "管理者があなたのパスワードを変更しました",
			Body: `{{name}} 様

管理者が {{app_name}} のアカウントのパスワードを変更しました。

ご自身で依頼した場合は、対応は不要です。

**心当たりがない場合は、管理者にお問い合わせください**。ログインページの「パスワードをお忘れですか？」から新しいパスワードを設定し、ログインして二要素認証の設定を確認することもできます。

{{app_name}}`,
		},
		"ko": {
			Subject: "관리자가 비밀번호를 변경했습니다",
			Body: `{{name}} 님, 안녕하세요.

관리자가 {{app_name}} 계정의 비밀번호를 변경했습니다.

직접 요청하셨다면 따로 조치하실 필요가 없습니다.

**알고 계신 내용이 아니라면 관리자에게 문의하세요.** 로그인 페이지의 ‘비밀번호를 잊으셨습니까?’에서 새 비밀번호를 설정한 다음, 로그인하여 2단계 인증 설정을 점검할 수도 있습니다.

감사합니다.
{{app_name}}`,
		},
		//nolint:misspell // the pl text: "nowe" is Polish, not a misspelling of "now"
		"pl": {
			Subject: "Administrator zmienił Twoje hasło",
			Body: `Dzień dobry {{name}},

Administrator zmienił hasło do Twojego konta w {{app_name}}.

Jeśli zmiana nastąpiła na Twoją prośbę, nie musisz nic robić.

**Jeśli się tego nie spodziewasz, skontaktuj się z administratorem.** Możesz też ustawić nowe hasło za pomocą linku „Nie pamiętasz hasła?” na stronie logowania, a potem zalogować się i sprawdzić ustawienia uwierzytelniania dwuskładnikowego.

Pozdrawiamy
{{app_name}}`,
		},
		"pt-BR": {
			Subject: "Um administrador alterou a sua senha",
			Body: `Olá {{name}},

Um administrador alterou a senha da sua conta {{app_name}}.

Se você pediu essa alteração, não é preciso fazer nada.

**Se você não esperava por isso, entre em contato com o administrador.** Você também pode escolher uma nova senha em "Esqueceu sua senha?" na página de entrada, depois entrar na sua conta e conferir as configurações de autenticação de dois fatores.

Atenciosamente,
{{app_name}}`,
		},
		"ru": {
			Subject: "Администратор изменил ваш пароль",
			Body: `Здравствуйте, {{name}}!

Администратор изменил пароль вашего аккаунта в {{app_name}}.

Если вы об этом просили, ничего делать не нужно.

**Если вы этого не ожидали, обратитесь к администратору.** Вы также можете задать новый пароль через ссылку «Забыли пароль?» на странице входа, затем войти и проверить настройки двухфакторной аутентификации.

С уважением,
{{app_name}}`,
		},
		"sw": {
			Subject: "Msimamizi amebadilisha nenosiri lako",
			Body: "Habari {{name}},\n\n" +
				"Msimamizi amebadilisha nenosiri la akaunti yako ya {{app_name}}.\n\n" +
				"Ikiwa uliomba hili, huhitaji kufanya chochote.\n\n" +
				"**Ikiwa hukutarajia hili, wasiliana na msimamizi wako.** Unaweza pia kuchagua nenosiri jipya kupitia \"Umesahau nenosiri?\" kwenye ukurasa wa kuingia, kisha ingia na ukague mipangilio yako ya uthibitishaji wa hatua mbili.\n\n" +
				"Kwa heshima,\n{{app_name}}",
		},
		"zh-Hans": {
			Subject: "管理员更改了您的密码",
			Body: `{{name}}，您好：

管理员更改了您的 {{app_name}} 账户的密码。

如果这是您申请的，则无需进行任何操作。

**如果您对此并不知情，请联系您的管理员**。您也可以在登录页面通过“忘记密码？”设置新密码，然后登录并检查您的双因素认证设置。

{{app_name}}`,
		},
	},
}
