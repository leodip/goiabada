package emailtemplate

// OTPDisabledByAdministrator reports that an administrator removed the authenticator app.
var OTPDisabledByAdministrator = &Email{
	ID: "otp_disabled_by_administrator",
	Placeholders: []Placeholder{
		{Name: AppName}, {Name: Name},
	},
	BuiltIn: map[string]Text{
		"en": {
			Subject: "An administrator removed your authenticator app",
			Body: `Hello {{name}},

An administrator removed the authenticator app from your {{app_name}} account.

**If you weren't expecting it, contact your administrator.** You can also choose a new password with "Forgot your password?" on the sign-in page, then sign in and check your two-factor authentication settings.

Best regards,
{{app_name}}`,
		},
		"ar": {
			Subject: "أزال أحد المسؤولين تطبيق المصادقة الخاص بك",
			Body: `مرحبًا {{name}}،

أزال أحد المسؤولين تطبيق المصادقة من حسابك في {{app_name}}.

**إذا لم يكن ذلك متوقعًا، يرجى التواصل مع المسؤول.** يمكنك أيضًا اختيار كلمة مرور جديدة عبر "نسيت كلمة المرور؟" في صفحة تسجيل الدخول، ثم تسجيل الدخول ومراجعة إعدادات المصادقة الثنائية.

مع أطيب التحيات،
{{app_name}}`,
		},
		"de": {
			Subject: "Die Administration hat Ihre Authenticator-App entfernt",
			Body: `Guten Tag {{name}},

Die Administration hat die Authenticator-App aus Ihrem Konto bei {{app_name}} entfernt.

**Falls Sie damit nicht gerechnet haben, wenden Sie sich an Ihre Administration.** Sie können auch auf der Anmeldeseite über „Passwort vergessen?“ ein neues Passwort wählen, sich dann anmelden und Ihre Einstellungen zur Zwei-Faktor-Authentifizierung prüfen.

Mit freundlichen Grüßen
{{app_name}}`,
		},
		//nolint:misspell // "factores" is Spanish
		"es": {
			Subject: "Un administrador ha eliminado tu aplicación de autenticación",
			Body: `Hola, {{name}}:

Un administrador ha eliminado la aplicación de autenticación de tu cuenta de {{app_name}}.

**Si no lo esperabas, contacta con tu administrador.** También puedes elegir una contraseña nueva con «¿Olvidaste tu contraseña?» en la página de inicio de sesión. Después, inicia sesión y revisa la configuración de la autenticación de dos factores.

Un saludo,
{{app_name}}`,
		},
		"fr": {
			Subject: "Un administrateur a supprimé votre application d’authentification",
			Body: `Bonjour {{name}},

Un administrateur a supprimé l’application d’authentification de votre compte {{app_name}}.

**Si vous ne vous y attendiez pas, contactez votre administrateur.** Vous pouvez aussi choisir un nouveau mot de passe avec « Mot de passe oublié ? » sur la page de connexion, puis vous connecter et vérifier vos paramètres d’authentification à deux facteurs.

Cordialement,
{{app_name}}`,
		},
		"hi": {
			Subject: "एडमिन ने आपका ऑथेंटिकेटर ऐप हटा दिया",
			Body: `नमस्ते {{name}},

एक एडमिन ने आपके {{app_name}} खाते से ऑथेंटिकेटर ऐप हटा दिया है।

**अगर आपको इसकी उम्मीद नहीं थी, तो अपने एडमिन से संपर्क करें।** लॉग इन पेज पर "पासवर्ड याद नहीं है?" से नया पासवर्ड भी चुना जा सकता है, फिर लॉग इन करके अपनी टू-फ़ैक्टर ऑथेंटिकेशन सेटिंग जांचें।

धन्यवाद,
{{app_name}}`,
		},
		"id": {
			Subject: "Administrator telah menghapus aplikasi autentikator Anda",
			Body: `Halo {{name}},

Administrator telah menghapus aplikasi autentikator dari akun {{app_name}} Anda.

**Jika Anda tidak mengharapkannya, hubungi administrator Anda.** Anda juga dapat memilih kata sandi baru melalui "Lupa kata sandi?" di halaman masuk, lalu masuk dan periksa pengaturan autentikasi dua faktor Anda.

Salam,
{{app_name}}`,
		},
		"it": {
			Subject: "Un amministratore ha rimosso la tua app di autenticazione",
			Body: `Ciao {{name}},

Un amministratore ha rimosso l'app di autenticazione dal tuo account {{app_name}}.

**Se non te lo aspettavi, contatta il tuo amministratore.** Puoi anche scegliere una nuova password con «Hai dimenticato la password?» nella pagina di accesso, poi accedere e controllare le impostazioni dell'autenticazione a due fattori.

Un saluto,
{{app_name}}`,
		},
		"ja": {
			Subject: "管理者が認証アプリを削除しました",
			Body: `{{name}} 様

管理者が {{app_name}} のアカウントから認証アプリを削除しました。

**心当たりがない場合は、管理者にお問い合わせください**。ログインページの「パスワードをお忘れですか？」から新しいパスワードを設定し、ログインして二要素認証の設定を確認することもできます。

{{app_name}}`,
		},
		"ko": {
			Subject: "관리자가 인증 앱을 삭제했습니다",
			Body: `{{name}} 님, 안녕하세요.

관리자가 {{app_name}} 계정에서 인증 앱을 삭제했습니다.

**알고 계신 내용이 아니라면 관리자에게 문의하세요.** 로그인 페이지의 ‘비밀번호를 잊으셨습니까?’에서 새 비밀번호를 설정한 다음, 로그인하여 2단계 인증 설정을 점검할 수도 있습니다.

감사합니다.
{{app_name}}`,
		},
		//nolint:misspell // "nowe" is Polish
		"pl": {
			Subject: "Administrator usunął Twoją aplikację uwierzytelniającą",
			Body: `Dzień dobry {{name}},

Administrator usunął aplikację uwierzytelniającą z Twojego konta w {{app_name}}.

**Jeśli się tego nie spodziewasz, skontaktuj się z administratorem.** Możesz też ustawić nowe hasło za pomocą linku „Nie pamiętasz hasła?” na stronie logowania, a potem zalogować się i sprawdzić ustawienia uwierzytelniania dwuskładnikowego.

Pozdrawiamy
{{app_name}}`,
		},
		"pt-BR": {
			Subject: "Um administrador removeu seu aplicativo autenticador",
			Body: `Olá {{name}},

Um administrador removeu o aplicativo autenticador da sua conta {{app_name}}.

**Se você não esperava por isso, entre em contato com o administrador.** Você também pode escolher uma nova senha em "Esqueceu sua senha?" na página de entrada, depois entrar na sua conta e conferir as configurações de autenticação de dois fatores.

Atenciosamente,
{{app_name}}`,
		},
		"ru": {
			Subject: "Администратор удалил ваше приложение-аутентификатор",
			Body: `Здравствуйте, {{name}}!

Администратор удалил приложение-аутентификатор из вашего аккаунта в {{app_name}}.

**Если вы этого не ожидали, обратитесь к администратору.** Вы также можете задать новый пароль через ссылку «Забыли пароль?» на странице входа, затем войти и проверить настройки двухфакторной аутентификации.

С уважением,
{{app_name}}`,
		},
		"sw": {
			Subject: "Msimamizi ameondoa programu yako ya uthibitishaji",
			Body: `Habari {{name}},

Msimamizi ameondoa programu ya uthibitishaji kwenye akaunti yako ya {{app_name}}.

**Ikiwa hukutarajia hili, wasiliana na msimamizi wako.** Unaweza pia kuchagua nenosiri jipya kupitia "Umesahau nenosiri?" kwenye ukurasa wa kuingia, kisha ingia na ukague mipangilio yako ya uthibitishaji wa hatua mbili.

Kwa heshima,
{{app_name}}`,
		},
		"zh-Hans": {
			Subject: "管理员已移除您的身份验证器应用",
			Body: `{{name}}，您好：

管理员已从您的 {{app_name}} 账户中移除身份验证器应用。

**如果您对此并不知情，请联系您的管理员**。您也可以在登录页面通过“忘记密码？”设置新密码，然后登录并检查您的双因素认证设置。

{{app_name}}`,
		},
	},
}
