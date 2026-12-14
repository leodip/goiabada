package emailtemplate

// OTPEnabled tells a user an authenticator was set up for their account, with the set of recovery
// codes it came with.
var OTPEnabled = &Email{
	ID: "otp_enabled",
	Placeholders: []Placeholder{
		{Name: AppName}, {Name: Name},
	},
	BuiltIn: map[string]Text{
		"en": {
			Subject: "Two-factor authentication was set up",
			Body: `Hello {{name}},

Two-factor authentication was set up on your {{app_name}} account. Signing in to apps that use two-factor authentication now asks for a code from the authenticator app that was set up. It came with a new set of recovery codes, which sign you in if you lose that app.

If you set it up, you don't need to do anything. Keep your recovery codes somewhere safe.

**If you didn't, someone else may know your password.** Choose a new password with "Forgot your password?" on the sign-in page, then sign in and check your two-factor authentication settings, or contact your administrator.

Best regards,
{{app_name}}`,
		},
		"ar": {
			Subject: "تم إعداد المصادقة الثنائية",
			Body: `مرحبًا {{name}}،

تم إعداد المصادقة الثنائية لحسابك في {{app_name}}. أصبح تسجيل الدخول إلى التطبيقات التي تستخدم المصادقة الثنائية يتطلب الآن رمزًا من تطبيق المصادقة الذي تم إعداده. وقد جاءت معه مجموعة جديدة من رموز الاسترداد، تتيح لك تسجيل الدخول إذا فقدت ذلك التطبيق.

إذا كان الإعداد منك، فلا حاجة إلى أي إجراء. يرجى حفظ رموز الاسترداد في مكان آمن.

**إذا لم يكن منك، فقد يكون شخص آخر يعرف كلمة المرور الخاصة بك.** يرجى اختيار كلمة مرور جديدة عبر "نسيت كلمة المرور؟" في صفحة تسجيل الدخول، ثم تسجيل الدخول ومراجعة إعدادات المصادقة الثنائية، أو التواصل مع المسؤول.

مع أطيب التحيات،
{{app_name}}`,
		},
		"de": {
			Subject: "Die Zwei-Faktor-Authentifizierung wurde eingerichtet",
			Body: `Guten Tag {{name}},

für Ihr Konto bei {{app_name}} wurde die Zwei-Faktor-Authentifizierung eingerichtet. Bei der Anmeldung bei Apps, die Zwei-Faktor-Authentifizierung verwenden, wird jetzt ein Code aus der eingerichteten Authenticator-App abgefragt. Dazu wurde ein neuer Satz Wiederherstellungscodes erstellt, mit dem Sie sich anmelden können, falls Sie diese App verlieren.

Falls Sie sie selbst eingerichtet haben, brauchen Sie nichts zu tun. Bewahren Sie Ihre Wiederherstellungscodes sicher auf.

**Andernfalls kennt möglicherweise jemand Ihr Passwort.** Wählen Sie auf der Anmeldeseite über „Passwort vergessen?“ ein neues Passwort, melden Sie sich dann an und prüfen Sie Ihre Einstellungen zur Zwei-Faktor-Authentifizierung. Sie können sich auch an Ihre Administration wenden.

Mit freundlichen Grüßen
{{app_name}}`,
		},
		//nolint:misspell // the es text: "factores" is Spanish, not a misspelling of "factors"
		"es": {
			Subject: "Se ha configurado la autenticación de dos factores",
			Body: `Hola, {{name}}:

Se ha configurado la autenticación de dos factores en tu cuenta de {{app_name}}. Ahora, al iniciar sesión en las aplicaciones que usan la autenticación de dos factores, se pide un código de la aplicación de autenticación configurada. Viene con un nuevo conjunto de códigos de recuperación, que te permiten iniciar sesión si pierdes esa aplicación.

Si la has configurado tú, no necesitas hacer nada. Guarda tus códigos de recuperación en un lugar seguro.

**Si no has sido tú, puede que otra persona conozca tu contraseña.** Elige una contraseña nueva con «¿Olvidaste tu contraseña?» en la página de inicio de sesión. Después, inicia sesión y revisa la configuración de la autenticación de dos factores, o contacta con tu administrador.

Un saludo,
{{app_name}}`,
		},
		"fr": {
			Subject: "L’authentification à deux facteurs a été configurée",
			Body: `Bonjour {{name}},

L’authentification à deux facteurs a été configurée sur votre compte {{app_name}}. La connexion aux applications qui utilisent l’authentification à deux facteurs demande désormais un code de l’application d’authentification configurée. Un nouveau jeu de codes de récupération a été créé avec elle. Il vous permet de vous connecter si vous perdez cette application.

Si vous l’avez configurée, vous n’avez rien à faire. Conservez vos codes de récupération en lieu sûr.

**Sinon, une autre personne connaît peut-être votre mot de passe.** Choisissez un nouveau mot de passe avec « Mot de passe oublié ? » sur la page de connexion, puis connectez-vous et vérifiez vos paramètres d’authentification à deux facteurs, ou contactez votre administrateur.

Cordialement,
{{app_name}}`,
		},
		"hi": {
			Subject: "टू-फ़ैक्टर ऑथेंटिकेशन सेट अप किया गया है",
			Body: `नमस्ते {{name}},

आपके {{app_name}} खाते पर टू-फ़ैक्टर ऑथेंटिकेशन सेट अप किया गया है। अब टू-फ़ैक्टर ऑथेंटिकेशन का उपयोग करने वाले ऐप्लिकेशन में लॉग इन करते समय, सेट अप किए गए ऑथेंटिकेटर ऐप का कोड मांगा जाता है। इसके साथ रिकवरी कोड का एक नया सेट भी बनाया गया है, जिनसे वह ऑथेंटिकेटर ऐप खो जाने पर भी लॉग इन किया जा सकता है।

अगर इसे आपने सेट अप किया है, तो कुछ और करने की ज़रूरत नहीं है। अपने रिकवरी कोड किसी सुरक्षित जगह रखें।

**अगर इसे आपने सेट अप नहीं किया है, तो हो सकता है कि किसी और को आपका पासवर्ड पता हो।** लॉग इन पेज पर "पासवर्ड याद नहीं है?" से नया पासवर्ड चुनें, फिर लॉग इन करके अपनी टू-फ़ैक्टर ऑथेंटिकेशन सेटिंग जांचें, या अपने एडमिन से संपर्क करें।

धन्यवाद,
{{app_name}}`,
		},
		"id": {
			Subject: "Autentikasi dua faktor telah disiapkan",
			Body: `Halo {{name}},

Autentikasi dua faktor telah disiapkan di akun {{app_name}} Anda. Saat masuk ke aplikasi yang menggunakan autentikasi dua faktor, kini Anda diminta memasukkan kode dari aplikasi autentikator yang disiapkan. Bersamaan dengan itu dibuat satu set kode pemulihan baru, yang dapat Anda gunakan untuk masuk jika aplikasi tersebut hilang.

Jika Anda yang menyiapkannya, Anda tidak perlu melakukan apa pun. Simpan kode pemulihan Anda di tempat yang aman.

**Jika bukan Anda, orang lain mungkin mengetahui kata sandi Anda.** Pilih kata sandi baru melalui "Lupa kata sandi?" di halaman masuk, lalu masuk dan periksa pengaturan autentikasi dua faktor Anda, atau hubungi administrator Anda.

Salam,
{{app_name}}`,
		},
		"it": {
			Subject: "L'autenticazione a due fattori è stata configurata",
			Body: `Ciao {{name}},

L'autenticazione a due fattori è stata configurata sul tuo account {{app_name}}. Ora l'accesso alle app che usano l'autenticazione a due fattori chiede un codice dell'app di autenticazione configurata. Insieme è stato creato un nuovo set di codici di recupero, che ti permettono di accedere se perdi quell'app.

Se l'hai configurata tu, non devi fare nulla. Conserva i codici di recupero in un posto sicuro.

**Altrimenti, qualcun altro potrebbe conoscere la tua password.** Scegli una nuova password con «Hai dimenticato la password?» nella pagina di accesso, poi accedi e controlla le impostazioni dell'autenticazione a due fattori, oppure contatta il tuo amministratore.

Un saluto,
{{app_name}}`,
		},
		"ja": {
			Subject: "二要素認証が設定されました",
			Body: `{{name}} 様

{{app_name}} のアカウントに二要素認証が設定されました。今後、二要素認証を使用するアプリケーションにログインするときは、設定された認証アプリのコードの入力が求められます。あわせて新しいリカバリーコードが発行されました。認証アプリを紛失した場合は、これらのコードでログインできます。

ご自身で設定した場合は、対応は不要です。リカバリーコードは安全な場所に保管してください。

**ご自身で行っていない場合は、第三者があなたのパスワードを知っている可能性があります**。ログインページの「パスワードをお忘れですか？」から新しいパスワードを設定し、ログインして二要素認証の設定を確認するか、管理者にお問い合わせください。

{{app_name}}`,
		},
		"ko": {
			Subject: "2단계 인증이 설정되었습니다",
			Body: `{{name}} 님, 안녕하세요.

{{app_name}} 계정에 2단계 인증이 설정되었습니다. 이제 2단계 인증을 사용하는 애플리케이션에 로그인할 때 설정된 인증 앱의 코드를 입력해야 합니다. 새 복구 코드 세트도 함께 발급되었으며, 인증 앱을 잃어버렸을 때 이 코드로 로그인할 수 있습니다.

직접 설정하셨다면 따로 조치하실 필요가 없습니다. 복구 코드는 안전한 곳에 보관하세요.

**직접 설정하지 않으셨다면 다른 사람이 비밀번호를 알고 있을 수 있습니다.** 로그인 페이지의 ‘비밀번호를 잊으셨습니까?’에서 새 비밀번호를 설정한 다음, 로그인하여 2단계 인증 설정을 점검하거나 관리자에게 문의하세요.

감사합니다.
{{app_name}}`,
		},
		//nolint:misspell // the pl text: "nowe" is Polish, not a misspelling of "now"
		"pl": {
			Subject: "Skonfigurowano uwierzytelnianie dwuskładnikowe",
			Body: `Dzień dobry {{name}},

Na Twoim koncie w {{app_name}} skonfigurowano uwierzytelnianie dwuskładnikowe. Logowanie do aplikacji, które z niego korzystają, wymaga teraz kodu ze skonfigurowanej aplikacji uwierzytelniającej. Razem z nią utworzono nowy zestaw kodów odzyskiwania, które pozwolą Ci się zalogować, jeśli stracisz tę aplikację.

Jeśli to Ty, nie musisz nic robić. Przechowuj kody odzyskiwania w bezpiecznym miejscu.

**Jeśli nie, ktoś inny może znać Twoje hasło.** Ustaw nowe hasło za pomocą linku „Nie pamiętasz hasła?” na stronie logowania, a potem zaloguj się i sprawdź ustawienia uwierzytelniania dwuskładnikowego albo skontaktuj się z administratorem.

Pozdrawiamy
{{app_name}}`,
		},
		"pt-BR": {
			Subject: "A autenticação de dois fatores foi configurada",
			Body: `Olá {{name}},

A autenticação de dois fatores foi configurada na sua conta {{app_name}}. Agora, para entrar em aplicativos que usam a autenticação de dois fatores, é pedido um código do aplicativo autenticador configurado. Ela veio com um novo conjunto de códigos de recuperação, que permitem entrar se você perder esse aplicativo.

Se foi você quem a configurou, não é preciso fazer nada. Guarde seus códigos de recuperação em um lugar seguro.

**Se não foi você, outra pessoa pode saber a sua senha.** Escolha uma nova senha em "Esqueceu sua senha?" na página de entrada, depois entre na sua conta e confira as configurações de autenticação de dois fatores, ou entre em contato com o administrador.

Atenciosamente,
{{app_name}}`,
		},
		"ru": {
			Subject: "Двухфакторная аутентификация настроена",
			Body: `Здравствуйте, {{name}}!

Для вашего аккаунта в {{app_name}} настроена двухфакторная аутентификация. Теперь при входе в приложения, которые используют двухфакторную аутентификацию, запрашивается код из настроенного приложения-аутентификатора. Вместе с ней создан новый набор кодов восстановления, с которыми можно войти, если вы потеряете это приложение.

Если ее настроили вы, ничего делать не нужно. Храните коды восстановления в надежном месте.

**Если нет, возможно, ваш пароль известен кому-то еще.** Задайте новый пароль через ссылку «Забыли пароль?» на странице входа, затем войдите и проверьте настройки двухфакторной аутентификации или обратитесь к администратору.

С уважением,
{{app_name}}`,
		},
		"sw": {
			Subject: "Uthibitishaji wa hatua mbili umewekwa",
			Body: "Habari {{name}},\n\n" +
				"Uthibitishaji wa hatua mbili umewekwa kwenye akaunti yako ya {{app_name}}. Kuingia kwenye programu zinazotumia uthibitishaji wa hatua mbili sasa kunaomba msimbo wa matumizi moja kutoka kwenye programu ya uthibitishaji iliyowekwa. Uthibitishaji huo uliambatana na seti mpya ya misimbo ya kurejesha akaunti, ambayo hukuwezesha kuingia ukipoteza programu hiyo.\n\n" +
				"Ikiwa uliuweka mwenyewe, huhitaji kufanya chochote. Hifadhi misimbo yako ya kurejesha akaunti mahali salama.\n\n" +
				"**Ikiwa hukufanya hivyo, huenda mtu mwingine anajua nenosiri lako.** Chagua nenosiri jipya kupitia \"Umesahau nenosiri?\" kwenye ukurasa wa kuingia, kisha ingia na ukague mipangilio yako ya uthibitishaji wa hatua mbili, au wasiliana na msimamizi wako.\n\n" +
				"Kwa heshima,\n{{app_name}}",
		},
		"zh-Hans": {
			Subject: "已设置双因素认证",
			Body: `{{name}}，您好：

您的 {{app_name}} 账户已设置双因素认证。现在，登录使用双因素认证的应用时，系统会要求您输入所设置的身份验证器应用中的一次性验证码。同时还生成了一组新的恢复代码，如果您丢失了该应用，可以用它们登录。

如果是您本人设置的，则无需进行任何操作。请将恢复代码保存在安全的地方。

**如果不是您本人操作，可能有其他人知道您的密码**。请在登录页面通过“忘记密码？”设置新密码，然后登录并检查您的双因素认证设置，或联系您的管理员。

{{app_name}}`,
		},
	},
}
