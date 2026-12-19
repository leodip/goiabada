package emailtemplate

// OTPDisabled reports that the user removed their authenticator app.
var OTPDisabled = &Email{
	ID: "otp_disabled",
	Placeholders: []Placeholder{
		{Name: AppName}, {Name: Name},
	},
	BuiltIn: map[string]Text{
		"en": {
			Subject: "Your authenticator app was removed",
			Body: `Hello {{name}},

The authenticator app was removed from your {{app_name}} account.

If you made this change, you don't need to do anything.

**If you didn't, someone else may know your password.** Choose a new password with "Forgot your password?" on the sign-in page, then sign in and check your two-factor authentication settings, or contact your administrator.

Best regards,
{{app_name}}`,
		},
		"ar": {
			Subject: "تمت إزالة تطبيق المصادقة الخاص بك",
			Body: `مرحبًا {{name}}،

أزلت تطبيق المصادقة من حسابك في {{app_name}}.

إذا كان هذا التغيير منك، فلا حاجة إلى أي إجراء.

**إذا لم يكن منك، فقد يكون شخص آخر يعرف كلمة المرور الخاصة بك.** يرجى اختيار كلمة مرور جديدة عبر "نسيت كلمة المرور؟" في صفحة تسجيل الدخول، ثم تسجيل الدخول ومراجعة إعدادات المصادقة الثنائية، أو التواصل مع المسؤول.

مع أطيب التحيات،
{{app_name}}`,
		},
		"de": {
			Subject: "Ihre Authenticator-App wurde entfernt",
			Body: `Guten Tag {{name}},

Sie haben die Authenticator-App aus Ihrem Konto bei {{app_name}} entfernt.

Falls Sie diese Änderung selbst vorgenommen haben, brauchen Sie nichts zu tun.

**Andernfalls kennt möglicherweise jemand Ihr Passwort.** Wählen Sie auf der Anmeldeseite über „Passwort vergessen?“ ein neues Passwort, melden Sie sich dann an und prüfen Sie Ihre Einstellungen zur Zwei-Faktor-Authentifizierung. Sie können sich auch an Ihre Administration wenden.

Mit freundlichen Grüßen
{{app_name}}`,
		},
		//nolint:misspell // "factores" is Spanish
		"es": {
			Subject: "Se ha eliminado tu aplicación de autenticación",
			Body: `Hola, {{name}}:

Has eliminado la aplicación de autenticación de tu cuenta de {{app_name}}.

Si has hecho este cambio, no necesitas hacer nada.

**Si no has sido tú, puede que otra persona conozca tu contraseña.** Elige una contraseña nueva con «¿Olvidaste tu contraseña?» en la página de inicio de sesión. Después, inicia sesión y revisa la configuración de la autenticación de dos factores, o contacta con tu administrador.

Un saludo,
{{app_name}}`,
		},
		"fr": {
			Subject: "Votre application d’authentification a été supprimée",
			Body: `Bonjour {{name}},

Vous avez supprimé l’application d’authentification de votre compte {{app_name}}.

Si vous avez effectué cette modification, vous n’avez rien à faire.

**Sinon, une autre personne connaît peut-être votre mot de passe.** Choisissez un nouveau mot de passe avec « Mot de passe oublié ? » sur la page de connexion, puis connectez-vous et vérifiez vos paramètres d’authentification à deux facteurs, ou contactez votre administrateur.

Cordialement,
{{app_name}}`,
		},
		"hi": {
			Subject: "आपका ऑथेंटिकेटर ऐप हटा दिया गया",
			Body: `नमस्ते {{name}},

आपने अपने {{app_name}} खाते से ऑथेंटिकेटर ऐप हटा दिया है।

अगर यह बदलाव आपने किया है, तो कुछ और करने की ज़रूरत नहीं है।

**अगर यह बदलाव आपने नहीं किया है, तो हो सकता है कि किसी और को आपका पासवर्ड पता हो।** लॉग इन पेज पर "पासवर्ड याद नहीं है?" से नया पासवर्ड चुनें, फिर लॉग इन करके अपनी टू-फ़ैक्टर ऑथेंटिकेशन सेटिंग जांचें, या अपने एडमिन से संपर्क करें।

धन्यवाद,
{{app_name}}`,
		},
		"id": {
			Subject: "Aplikasi autentikator Anda telah dihapus",
			Body: `Halo {{name}},

Anda telah menghapus aplikasi autentikator dari akun {{app_name}} Anda.

Jika Anda yang melakukan perubahan ini, Anda tidak perlu melakukan apa pun.

**Jika bukan Anda, orang lain mungkin mengetahui kata sandi Anda.** Pilih kata sandi baru melalui "Lupa kata sandi?" di halaman masuk, lalu masuk dan periksa pengaturan autentikasi dua faktor Anda, atau hubungi administrator Anda.

Salam,
{{app_name}}`,
		},
		"it": {
			Subject: "La tua app di autenticazione è stata rimossa",
			Body: `Ciao {{name}},

Hai rimosso l'app di autenticazione dal tuo account {{app_name}}.

Se hai effettuato tu la modifica, non devi fare nulla.

**Altrimenti, qualcun altro potrebbe conoscere la tua password.** Scegli una nuova password con «Hai dimenticato la password?» nella pagina di accesso, poi accedi e controlla le impostazioni dell'autenticazione a due fattori, oppure contatta il tuo amministratore.

Un saluto,
{{app_name}}`,
		},
		"ja": {
			Subject: "認証アプリが削除されました",
			Body: `{{name}} 様

{{app_name}} のアカウントから認証アプリを削除しました。

この変更をご自身で行った場合は、対応は不要です。

**ご自身で行っていない場合は、第三者があなたのパスワードを知っている可能性があります**。ログインページの「パスワードをお忘れですか？」から新しいパスワードを設定し、ログインして二要素認証の設定を確認するか、管理者にお問い合わせください。

{{app_name}}`,
		},
		"ko": {
			Subject: "인증 앱이 삭제되었습니다",
			Body: `{{name}} 님, 안녕하세요.

{{app_name}} 계정에서 인증 앱을 삭제했습니다.

직접 변경하셨다면 따로 조치하실 필요가 없습니다.

**직접 변경하지 않으셨다면 다른 사람이 비밀번호를 알고 있을 수 있습니다.** 로그인 페이지의 ‘비밀번호를 잊으셨습니까?’에서 새 비밀번호를 설정한 다음, 로그인하여 2단계 인증 설정을 점검하거나 관리자에게 문의하세요.

감사합니다.
{{app_name}}`,
		},
		//nolint:misspell // "nowe" is Polish
		"pl": {
			Subject: "Usunięto Twoją aplikację uwierzytelniającą",
			Body: `Dzień dobry {{name}},

W ustawieniach Twojego konta w {{app_name}} usunięto aplikację uwierzytelniającą.

Jeśli to Twoja zmiana, nie musisz nic robić.

**Jeśli nie, ktoś inny może znać Twoje hasło.** Ustaw nowe hasło za pomocą linku „Nie pamiętasz hasła?” na stronie logowania, a potem zaloguj się i sprawdź ustawienia uwierzytelniania dwuskładnikowego albo skontaktuj się z administratorem.

Pozdrawiamy
{{app_name}}`,
		},
		"pt-BR": {
			Subject: "Seu aplicativo autenticador foi removido",
			Body: `Olá {{name}},

Você removeu o aplicativo autenticador da sua conta {{app_name}}.

Se foi você quem fez essa alteração, não é preciso fazer nada.

**Se não foi você, outra pessoa pode saber a sua senha.** Escolha uma nova senha em "Esqueceu sua senha?" na página de entrada, depois entre na sua conta e confira as configurações de autenticação de dois fatores, ou entre em contato com o administrador.

Atenciosamente,
{{app_name}}`,
		},
		"ru": {
			Subject: "Приложение-аутентификатор удалено",
			Body: `Здравствуйте, {{name}}!

Вы удалили приложение-аутентификатор из своего аккаунта в {{app_name}}.

Если это изменение внесли вы, ничего делать не нужно.

**Если нет, возможно, ваш пароль известен кому-то еще.** Задайте новый пароль через ссылку «Забыли пароль?» на странице входа, затем войдите и проверьте настройки двухфакторной аутентификации или обратитесь к администратору.

С уважением,
{{app_name}}`,
		},
		"sw": {
			Subject: "Programu yako ya uthibitishaji imeondolewa",
			Body: `Habari {{name}},

Umeondoa programu ya uthibitishaji kwenye akaunti yako ya {{app_name}}.

Ikiwa ulifanya mabadiliko haya, huhitaji kufanya chochote.

**Ikiwa hukufanya hivyo, huenda mtu mwingine anajua nenosiri lako.** Chagua nenosiri jipya kupitia "Umesahau nenosiri?" kwenye ukurasa wa kuingia, kisha ingia na ukague mipangilio yako ya uthibitishaji wa hatua mbili, au wasiliana na msimamizi wako.

Kwa heshima,
{{app_name}}`,
		},
		"zh-Hans": {
			Subject: "已移除身份验证器应用",
			Body: `{{name}}，您好：

您已从 {{app_name}} 账户中移除身份验证器应用。

如果这是您本人所做的更改，则无需进行任何操作。

**如果不是您本人操作，可能有其他人知道您的密码**。请在登录页面通过“忘记密码？”设置新密码，然后登录并检查您的双因素认证设置，或联系您的管理员。

{{app_name}}`,
		},
	},
}
