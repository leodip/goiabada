package emailtemplate

// PasswordChanged tells a user their password was changed on the Account pages.
var PasswordChanged = &Email{
	ID: "password_changed",
	Placeholders: []Placeholder{
		{Name: AppName}, {Name: Name},
	},
	BuiltIn: map[string]Text{
		"en": {
			Subject: "Your password was changed",
			Body: `Hello {{name}},

The password for your {{app_name}} account was changed from your account settings.

If you made this change, you don't need to do anything.

**If you didn't, someone else may be using your account.** Choose a new password with "Forgot your password?" on the sign-in page, then sign in and check your two-factor authentication settings, or contact your administrator.

Best regards,
{{app_name}}`,
		},
		"ar": {
			Subject: "تم تغيير كلمة المرور",
			Body: `مرحبًا {{name}}،

تم تغيير كلمة المرور لحسابك في {{app_name}} من إعدادات حسابك.

إذا كان هذا التغيير منك، فلا حاجة إلى أي إجراء.

**إذا لم يكن منك، فقد يكون شخص آخر يستخدم حسابك.** يرجى اختيار كلمة مرور جديدة عبر "نسيت كلمة المرور؟" في صفحة تسجيل الدخول، ثم تسجيل الدخول ومراجعة إعدادات المصادقة الثنائية، أو التواصل مع المسؤول.

مع أطيب التحيات،
{{app_name}}`,
		},
		"de": {
			Subject: "Ihr Passwort wurde geändert",
			Body: `Guten Tag {{name}},

das Passwort Ihres Kontos bei {{app_name}} wurde in Ihren Kontoeinstellungen geändert.

Falls Sie diese Änderung selbst vorgenommen haben, brauchen Sie nichts zu tun.

**Andernfalls verwendet möglicherweise jemand anderes Ihr Konto.** Wählen Sie auf der Anmeldeseite über „Passwort vergessen?“ ein neues Passwort, melden Sie sich dann an und prüfen Sie Ihre Einstellungen zur Zwei-Faktor-Authentifizierung. Sie können sich auch an Ihre Administration wenden.

Mit freundlichen Grüßen
{{app_name}}`,
		},
		//nolint:misspell // the es text: "factores" is Spanish, not a misspelling of "factors"
		"es": {
			Subject: "Tu contraseña ha cambiado",
			Body: `Hola, {{name}}:

La contraseña de tu cuenta de {{app_name}} se ha cambiado desde la configuración de tu cuenta.

Si has hecho este cambio, no necesitas hacer nada.

**Si no has sido tú, puede que otra persona esté usando tu cuenta.** Elige una contraseña nueva con «¿Olvidaste tu contraseña?» en la página de inicio de sesión. Después, inicia sesión y revisa la configuración de la autenticación de dos factores, o contacta con tu administrador.

Un saludo,
{{app_name}}`,
		},
		"fr": {
			Subject: "Votre mot de passe a été modifié",
			Body: `Bonjour {{name}},

Le mot de passe de votre compte {{app_name}} a été modifié depuis les paramètres de votre compte.

Si vous avez effectué cette modification, vous n’avez rien à faire.

**Sinon, une autre personne utilise peut-être votre compte.** Choisissez un nouveau mot de passe avec « Mot de passe oublié ? » sur la page de connexion, puis connectez-vous et vérifiez vos paramètres d’authentification à deux facteurs, ou contactez votre administrateur.

Cordialement,
{{app_name}}`,
		},
		"hi": {
			Subject: "आपका पासवर्ड बदल दिया गया है",
			Body: `नमस्ते {{name}},

खाता सेटिंग से आपके {{app_name}} खाते का पासवर्ड बदल दिया गया है।

अगर यह बदलाव आपने किया है, तो कुछ और करने की ज़रूरत नहीं है।

**अगर यह बदलाव आपने नहीं किया है, तो हो सकता है कि कोई और आपके खाते का उपयोग कर रहा हो।** लॉग इन पेज पर "पासवर्ड याद नहीं है?" से नया पासवर्ड चुनें, फिर लॉग इन करके अपनी टू-फ़ैक्टर ऑथेंटिकेशन सेटिंग जांचें, या अपने एडमिन से संपर्क करें।

धन्यवाद,
{{app_name}}`,
		},
		"id": {
			Subject: "Kata sandi Anda telah diubah",
			Body: `Halo {{name}},

Kata sandi akun {{app_name}} Anda telah diubah dari pengaturan akun Anda.

Jika Anda yang melakukan perubahan ini, Anda tidak perlu melakukan apa pun.

**Jika bukan Anda, orang lain mungkin sedang menggunakan akun Anda.** Pilih kata sandi baru melalui "Lupa kata sandi?" di halaman masuk, lalu masuk dan periksa pengaturan autentikasi dua faktor Anda, atau hubungi administrator Anda.

Salam,
{{app_name}}`,
		},
		"it": {
			Subject: "La tua password è stata cambiata",
			Body: `Ciao {{name}},

La password del tuo account {{app_name}} è stata cambiata dalle impostazioni del tuo account.

Se hai effettuato tu la modifica, non devi fare nulla.

**Altrimenti, qualcun altro potrebbe usare il tuo account.** Scegli una nuova password con «Hai dimenticato la password?» nella pagina di accesso, poi accedi e controlla le impostazioni dell'autenticazione a due fattori, oppure contatta il tuo amministratore.

Un saluto,
{{app_name}}`,
		},
		"ja": {
			Subject: "パスワードが変更されました",
			Body: `{{name}} 様

{{app_name}} のアカウントのパスワードが、アカウント設定から変更されました。

この変更をご自身で行った場合は、対応は不要です。

**ご自身で行っていない場合は、第三者があなたのアカウントを使用している可能性があります**。ログインページの「パスワードをお忘れですか？」から新しいパスワードを設定し、ログインして二要素認証の設定を確認するか、管理者にお問い合わせください。

{{app_name}}`,
		},
		"ko": {
			Subject: "비밀번호가 변경되었습니다",
			Body: `{{name}} 님, 안녕하세요.

계정 설정에서 {{app_name}} 계정의 비밀번호가 변경되었습니다.

직접 변경하셨다면 따로 조치하실 필요가 없습니다.

**직접 변경하지 않으셨다면 다른 사람이 계정을 사용하고 있을 수 있습니다.** 로그인 페이지의 ‘비밀번호를 잊으셨습니까?’에서 새 비밀번호를 설정한 다음, 로그인하여 2단계 인증 설정을 점검하거나 관리자에게 문의하세요.

감사합니다.
{{app_name}}`,
		},
		//nolint:misspell // the pl text: "nowe" is Polish, not a misspelling of "now"
		"pl": {
			Subject: "Zmieniono Twoje hasło",
			Body: `Dzień dobry {{name}},

Hasło do Twojego konta w {{app_name}} zostało zmienione w ustawieniach konta.

Jeśli to Twoja zmiana, nie musisz nic robić.

**Jeśli nie, ktoś inny może korzystać z Twojego konta.** Ustaw nowe hasło za pomocą linku „Nie pamiętasz hasła?” na stronie logowania, a potem zaloguj się i sprawdź ustawienia uwierzytelniania dwuskładnikowego albo skontaktuj się z administratorem.

Pozdrawiamy
{{app_name}}`,
		},
		"pt-BR": {
			Subject: "Sua senha foi alterada",
			Body: `Olá {{name}},

A senha da sua conta {{app_name}} foi alterada nas configurações da sua conta.

Se foi você quem fez essa alteração, não é preciso fazer nada.

**Se não foi você, outra pessoa pode estar usando a sua conta.** Escolha uma nova senha em "Esqueceu sua senha?" na página de entrada, depois entre na sua conta e confira as configurações de autenticação de dois fatores, ou entre em contato com o administrador.

Atenciosamente,
{{app_name}}`,
		},
		"ru": {
			Subject: "Ваш пароль изменен",
			Body: `Здравствуйте, {{name}}!

Пароль вашего аккаунта в {{app_name}} изменен в настройках аккаунта.

Если это изменение внесли вы, ничего делать не нужно.

**Если нет, возможно, вашим аккаунтом пользуется кто-то другой.** Задайте новый пароль через ссылку «Забыли пароль?» на странице входа, затем войдите и проверьте настройки двухфакторной аутентификации или обратитесь к администратору.

С уважением,
{{app_name}}`,
		},
		"sw": {
			Subject: "Nenosiri lako limebadilishwa",
			Body: "Habari {{name}},\n\n" +
				"Nenosiri la akaunti yako ya {{app_name}} limebadilishwa kutoka kwenye mipangilio ya akaunti yako.\n\n" +
				"Ikiwa ulifanya mabadiliko haya, huhitaji kufanya chochote.\n\n" +
				"**Ikiwa hukufanya hivyo, huenda mtu mwingine anatumia akaunti yako.** Chagua nenosiri jipya kupitia \"Umesahau nenosiri?\" kwenye ukurasa wa kuingia, kisha ingia na ukague mipangilio yako ya uthibitishaji wa hatua mbili, au wasiliana na msimamizi wako.\n\n" +
				"Kwa heshima,\n{{app_name}}",
		},
		"zh-Hans": {
			Subject: "您的密码已更改",
			Body: `{{name}}，您好：

您的 {{app_name}} 账户的密码已通过账户设置更改。

如果这是您本人所做的更改，则无需进行任何操作。

**如果不是您本人操作，可能有其他人正在使用您的账户**。请在登录页面通过“忘记密码？”设置新密码，然后登录并检查您的双因素认证设置，或联系您的管理员。

{{app_name}}`,
		},
	},
}
