package emailtemplate

// PasswordReset tells a user their password was reset through a forgot-password link.
var PasswordReset = &Email{
	ID: "password_reset",
	Placeholders: []Placeholder{
		{Name: AppName}, {Name: Name},
	},
	BuiltIn: map[string]Text{
		"en": {
			Subject: "Your password was reset",
			Body: `Hello {{name}},

The password for your {{app_name}} account was reset with a link sent to this email address.

If you reset it, you don't need to do anything.

**If you didn't, someone else may be able to read your email and use your account.** Secure your email account, then choose a new password with "Forgot your password?" on the sign-in page, sign in and check your two-factor authentication settings, or contact your administrator.

Best regards,
{{app_name}}`,
		},
		"ar": {
			Subject: "تمت إعادة تعيين كلمة المرور",
			Body: `مرحبًا {{name}}،

تمت إعادة تعيين كلمة المرور لحسابك في {{app_name}} عبر رابط تم إرساله إلى عنوان البريد الإلكتروني هذا.

إذا كان ذلك منك، فلا حاجة إلى أي إجراء.

**إذا لم يكن ذلك منك، فقد يتمكن شخص آخر من قراءة بريدك الإلكتروني واستخدام حسابك.** يرجى تأمين حساب بريدك الإلكتروني، ثم اختيار كلمة مرور جديدة عبر "نسيت كلمة المرور؟" في صفحة تسجيل الدخول، وتسجيل الدخول ومراجعة إعدادات المصادقة الثنائية، أو التواصل مع المسؤول.

مع أطيب التحيات،
{{app_name}}`,
		},
		"de": {
			Subject: "Ihr Passwort wurde zurückgesetzt",
			Body: `Guten Tag {{name}},

das Passwort Ihres Kontos bei {{app_name}} wurde über einen Link zurückgesetzt, der an diese E-Mail-Adresse gesendet wurde.

Falls Sie es selbst zurückgesetzt haben, brauchen Sie nichts zu tun.

**Andernfalls kann möglicherweise jemand anderes Ihre E-Mails lesen und Ihr Konto verwenden.** Sichern Sie Ihr E-Mail-Konto, wählen Sie dann auf der Anmeldeseite über „Passwort vergessen?“ ein neues Passwort, melden Sie sich an und prüfen Sie Ihre Einstellungen zur Zwei-Faktor-Authentifizierung. Sie können sich auch an Ihre Administration wenden.

Mit freundlichen Grüßen
{{app_name}}`,
		},
		//nolint:misspell // the es text: "factores" is Spanish, not a misspelling of "factors"
		"es": {
			Subject: "Tu contraseña se ha restablecido",
			Body: `Hola, {{name}}:

La contraseña de tu cuenta de {{app_name}} se ha restablecido con un enlace enviado a esta dirección de correo electrónico.

Si la has restablecido tú, no necesitas hacer nada.

**Si no has sido tú, puede que otra persona lea tu correo y esté usando tu cuenta.** Protege tu cuenta de correo electrónico y elige una contraseña nueva con «¿Olvidaste tu contraseña?» en la página de inicio de sesión. Después, inicia sesión y revisa la configuración de la autenticación de dos factores, o contacta con tu administrador.

Un saludo,
{{app_name}}`,
		},
		"fr": {
			Subject: "Votre mot de passe a été réinitialisé",
			Body: `Bonjour {{name}},

Le mot de passe de votre compte {{app_name}} a été réinitialisé avec un lien envoyé à cette adresse e-mail.

Si vous l’avez réinitialisé vous-même, vous n’avez rien à faire.

**Sinon, une autre personne lit peut-être vos e-mails et utilise votre compte.** Sécurisez votre messagerie, puis choisissez un nouveau mot de passe avec « Mot de passe oublié ? » sur la page de connexion, connectez-vous et vérifiez vos paramètres d’authentification à deux facteurs, ou contactez votre administrateur.

Cordialement,
{{app_name}}`,
		},
		"hi": {
			Subject: "आपका पासवर्ड रीसेट कर दिया गया है",
			Body: `नमस्ते {{name}},

इस ईमेल पते पर भेजे गए लिंक से आपके {{app_name}} खाते का पासवर्ड रीसेट कर दिया गया है।

अगर इसे आपने रीसेट किया है, तो कुछ और करने की ज़रूरत नहीं है।

**अगर इसे आपने रीसेट नहीं किया है, तो हो सकता है कि कोई और आपके ईमेल पढ़ सकता हो और आपके खाते का उपयोग कर सकता हो।** अपने ईमेल खाते को सुरक्षित करें, फिर लॉग इन पेज पर "पासवर्ड याद नहीं है?" से नया पासवर्ड चुनें, लॉग इन करके अपनी टू-फ़ैक्टर ऑथेंटिकेशन सेटिंग जांचें, या अपने एडमिन से संपर्क करें।

धन्यवाद,
{{app_name}}`,
		},
		"id": {
			Subject: "Kata sandi Anda telah diatur ulang",
			Body: `Halo {{name}},

Kata sandi akun {{app_name}} Anda telah diatur ulang melalui tautan yang dikirim ke alamat email ini.

Jika Anda yang mengatur ulangnya, Anda tidak perlu melakukan apa pun.

**Jika bukan Anda, orang lain mungkin dapat membaca email Anda dan menggunakan akun Anda.** Amankan akun email Anda, lalu pilih kata sandi baru melalui "Lupa kata sandi?" di halaman masuk, masuk dan periksa pengaturan autentikasi dua faktor Anda, atau hubungi administrator Anda.

Salam,
{{app_name}}`,
		},
		"it": {
			Subject: "La tua password è stata reimpostata",
			Body: `Ciao {{name}},

La password del tuo account {{app_name}} è stata reimpostata con un link inviato a questo indirizzo email.

Se l'hai reimpostata tu, non devi fare nulla.

**Altrimenti, qualcun altro potrebbe leggere la tua email e usare il tuo account.** Proteggi il tuo account email, poi scegli una nuova password con «Hai dimenticato la password?» nella pagina di accesso, accedi e controlla le impostazioni dell'autenticazione a due fattori, oppure contatta il tuo amministratore.

Un saluto,
{{app_name}}`,
		},
		"ja": {
			Subject: "パスワードがリセットされました",
			Body: `{{name}} 様

{{app_name}} のアカウントのパスワードが、このメールアドレスに送信されたリンクからリセットされました。

ご自身でリセットした場合は、対応は不要です。

**ご自身で行っていない場合は、第三者があなたのメールを読み、アカウントを使用できる可能性があります**。メールアカウントの安全を確保したうえで、ログインページの「パスワードをお忘れですか？」から新しいパスワードを設定し、ログインして二要素認証の設定を確認するか、管理者にお問い合わせください。

{{app_name}}`,
		},
		"ko": {
			Subject: "비밀번호가 재설정되었습니다",
			Body: `{{name}} 님, 안녕하세요.

이 이메일 주소로 보낸 링크를 통해 {{app_name}} 계정의 비밀번호가 재설정되었습니다.

직접 재설정하셨다면 따로 조치하실 필요가 없습니다.

**직접 재설정하지 않으셨다면 다른 사람이 이메일을 읽고 계정을 사용할 수 있는 상황일 수 있습니다.** 이메일 계정을 안전하게 보호한 다음, 로그인 페이지의 ‘비밀번호를 잊으셨습니까?’에서 새 비밀번호를 설정하고 로그인하여 2단계 인증 설정을 점검하거나, 관리자에게 문의하세요.

감사합니다.
{{app_name}}`,
		},
		//nolint:misspell // the pl text: "adres" and "nowe" are Polish, not a misspelling of "address" and "now"
		"pl": {
			Subject: "Zresetowano Twoje hasło",
			Body: `Dzień dobry {{name}},

Hasło do Twojego konta w {{app_name}} zostało zresetowane za pomocą linku wysłanego na ten adres e-mail.

Jeśli to Ty, nie musisz nic robić.

**Jeśli nie, ktoś inny może mieć dostęp do Twojej poczty e-mail i korzystać z Twojego konta.** Zabezpiecz swoje konto pocztowe, a potem ustaw nowe hasło za pomocą linku „Nie pamiętasz hasła?” na stronie logowania, zaloguj się i sprawdź ustawienia uwierzytelniania dwuskładnikowego albo skontaktuj się z administratorem.

Pozdrawiamy
{{app_name}}`,
		},
		"pt-BR": {
			Subject: "Sua senha foi redefinida",
			Body: `Olá {{name}},

A senha da sua conta {{app_name}} foi redefinida com um link enviado para este endereço de e-mail.

Se foi você quem redefiniu, não é preciso fazer nada.

**Se não foi você, outra pessoa pode estar lendo o seu e-mail e usando a sua conta.** Proteja a sua conta de e-mail, depois escolha uma nova senha em "Esqueceu sua senha?" na página de entrada, entre na sua conta e confira as configurações de autenticação de dois fatores, ou entre em contato com o administrador.

Atenciosamente,
{{app_name}}`,
		},
		"ru": {
			Subject: "Ваш пароль сброшен",
			Body: `Здравствуйте, {{name}}!

Пароль вашего аккаунта в {{app_name}} сброшен по ссылке, отправленной на этот адрес электронной почты.

Если пароль сбросили вы, ничего делать не нужно.

**Если нет, возможно, кто-то другой может читать вашу почту и пользоваться вашим аккаунтом.** Защитите свой почтовый ящик, затем задайте новый пароль через ссылку «Забыли пароль?» на странице входа, войдите и проверьте настройки двухфакторной аутентификации или обратитесь к администратору.

С уважением,
{{app_name}}`,
		},
		"sw": {
			Subject: "Nenosiri lako limewekwa upya",
			Body: "Habari {{name}},\n\n" +
				"Nenosiri la akaunti yako ya {{app_name}} limewekwa upya kwa kutumia kiungo kilichotumwa kwenye anwani hii ya barua pepe.\n\n" +
				"Ikiwa uliliweka upya mwenyewe, huhitaji kufanya chochote.\n\n" +
				"**Ikiwa hukufanya hivyo, huenda mtu mwingine anaweza kusoma barua pepe yako na kutumia akaunti yako.** Linda akaunti yako ya barua pepe, kisha chagua nenosiri jipya kupitia \"Umesahau nenosiri?\" kwenye ukurasa wa kuingia, ingia na ukague mipangilio yako ya uthibitishaji wa hatua mbili, au wasiliana na msimamizi wako.\n\n" +
				"Kwa heshima,\n{{app_name}}",
		},
		"zh-Hans": {
			Subject: "您的密码已重置",
			Body: `{{name}}，您好：

您的 {{app_name}} 账户的密码已通过发送到此电子邮件地址的链接重置。

如果是您本人重置的，则无需进行任何操作。

**如果不是您本人操作，可能有其他人能够阅读您的电子邮件并使用您的账户**。请先确保您的电子邮件账户安全，然后在登录页面通过“忘记密码？”设置新密码，登录并检查您的双因素认证设置，或联系您的管理员。

{{app_name}}`,
		},
	},
}
