package emailtemplate

// RecoveryCodeUsed reports a sign-in and the number of unused recovery codes left.
var RecoveryCodeUsed = &Email{
	ID: "recovery_code_used",
	Placeholders: []Placeholder{
		{Name: AppName}, {Name: Name}, {Name: CodesLeft},
	},
	BuiltIn: map[string]Text{
		"en": {
			Subject: "A recovery code was used to sign in",
			Body: `Hello {{name}},

Someone signed in to your {{app_name}} account with a recovery code in place of your second sign-in method. That code cannot be used again. Unused recovery codes left: {{codes_left}}.

If it was you, check your sign-in methods and get a new set of recovery codes in your account settings if needed.

**If it wasn't you, someone else may know your password and have your recovery codes.** Change your password in your account settings. Get a new set of recovery codes to invalidate the old ones. If you need help, contact your administrator.

Best regards,
{{app_name}}`,
		},
		"ar": {
			Subject: "تم استخدام رمز استرداد لتسجيل الدخول",
			Body: `مرحبًا {{name}}،

تم استخدام رمز استرداد بدلًا من طريقة تسجيل الدخول الثانية لتسجيل الدخول إلى حسابك في {{app_name}}. لا يمكن استخدام ذلك الرمز مرة أخرى. رموز الاسترداد غير المستخدمة المتبقية: {{codes_left}}.

إذا كان ذلك منك، يرجى مراجعة طرق تسجيل الدخول والحصول على مجموعة جديدة من رموز الاسترداد من إعدادات حسابك عند الحاجة.

**إذا لم يكن ذلك منك، فقد يكون شخص آخر يعرف كلمة المرور الخاصة بك ولديه رموز الاسترداد الخاصة بك.** يرجى تغيير كلمة المرور في إعدادات حسابك. يرجى الحصول على مجموعة جديدة من رموز الاسترداد لإبطال الرموز القديمة. إذا احتجت إلى مساعدة، يرجى التواصل مع المسؤول.

مع أطيب التحيات،
{{app_name}}`,
		},
		"de": {
			Subject: "Für die Anmeldung wurde ein Wiederherstellungscode verwendet",
			Body: `Guten Tag {{name}},

Bei der Anmeldung bei Ihrem Konto bei {{app_name}} wurde anstelle Ihrer zweiten Anmeldemethode ein Wiederherstellungscode verwendet. Dieser Code ist jetzt ungültig. Verbleibende unbenutzte Wiederherstellungscodes: {{codes_left}}.

Wenn Sie das waren, prüfen Sie Ihre Anmeldemethoden und erstellen Sie bei Bedarf in Ihren Kontoeinstellungen neue Wiederherstellungscodes.

**Andernfalls kennt möglicherweise jemand Ihr Passwort und hat Ihre Wiederherstellungscodes.** Ändern Sie Ihr Passwort in Ihren Kontoeinstellungen. Erstellen Sie einen neuen Satz Wiederherstellungscodes, damit die bisherigen Codes ungültig werden. Falls Sie Hilfe benötigen, wenden Sie sich an Ihre Administration.

Mit freundlichen Grüßen
{{app_name}}`,
		},
		"es": {
			Subject: "Se ha usado un código de recuperación para iniciar sesión",
			Body: `Hola, {{name}}:

Se ha usado un código de recuperación en lugar de tu segundo método de inicio de sesión para acceder a tu cuenta de {{app_name}}. Ese código no se puede volver a usar. Códigos de recuperación sin usar restantes: {{codes_left}}.

Si has sido tú, revisa tus métodos de inicio de sesión y obtén un nuevo conjunto de códigos de recuperación en la configuración de tu cuenta si lo necesitas.

**Si no has sido tú, puede que otra persona conozca tu contraseña y tenga tus códigos de recuperación.** Cambia tu contraseña en la configuración de tu cuenta. Obtén un nuevo conjunto de códigos de recuperación para invalidar los anteriores. Si necesitas ayuda, contacta con tu administrador.

Un saludo,
{{app_name}}`,
		},
		"fr": {
			Subject: "Un code de récupération a été utilisé pour vous connecter",
			Body: `Bonjour {{name}},

Un code de récupération a été utilisé à la place de votre deuxième méthode de connexion pour accéder à votre compte {{app_name}}. Ce code ne peut plus être utilisé. Codes de récupération inutilisés restants : {{codes_left}}.

Si c’était vous, vérifiez vos méthodes de connexion et obtenez si nécessaire un nouveau jeu de codes de récupération dans les paramètres de votre compte.

**Sinon, une autre personne connaît peut-être votre mot de passe et possède vos codes de récupération.** Changez votre mot de passe dans les paramètres de votre compte. Obtenez un nouveau jeu de codes de récupération pour invalider les anciens. Si vous avez besoin d’aide, contactez votre administrateur.

Cordialement,
{{app_name}}`,
		},
		"hi": {
			Subject: "लॉग इन के लिए एक रिकवरी कोड का उपयोग किया गया",
			Body: `नमस्ते {{name}},

आपके {{app_name}} खाते में लॉग इन करने के लिए आपके दूसरे लॉग इन तरीके की जगह एक रिकवरी कोड का इस्तेमाल किया गया। वह कोड दोबारा इस्तेमाल नहीं किया जा सकता। अभी तक उपयोग न किए गए रिकवरी कोड: {{codes_left}}।

अगर आपने लॉग इन किया था, तो लॉग इन के अपने तरीके जांचें और ज़रूरत पड़ने पर खाता सेटिंग में रिकवरी कोड का नया सेट लें।

**अगर यह लॉग इन आपने नहीं किया था, तो हो सकता है कि किसी और को आपका पासवर्ड पता हो और उसके पास आपके रिकवरी कोड भी हों।** खाता सेटिंग में अपना पासवर्ड बदलें। पुराने रिकवरी कोड अमान्य करने के लिए नया सेट लें। अगर आपको मदद चाहिए, तो अपने एडमिन से संपर्क करें।

धन्यवाद,
{{app_name}}`,
		},
		"id": {
			Subject: "Kode pemulihan digunakan untuk masuk",
			Body: `Halo {{name}},

Kode pemulihan digunakan sebagai pengganti metode masuk kedua Anda untuk masuk ke akun {{app_name}} Anda. Kode itu tidak dapat digunakan lagi. Sisa kode pemulihan yang belum digunakan: {{codes_left}}.

Jika Anda yang masuk, periksa metode masuk Anda dan dapatkan satu set kode pemulihan baru di pengaturan akun jika perlu.

**Jika bukan Anda, orang lain mungkin mengetahui kata sandi Anda dan memiliki kode pemulihan Anda.** Ubah kata sandi Anda di pengaturan akun. Dapatkan satu set kode pemulihan baru agar kode lama tidak berlaku lagi. Jika perlu bantuan, hubungi administrator Anda.

Salam,
{{app_name}}`,
		},
		"it": {
			Subject: "È stato usato un codice di recupero per accedere",
			Body: `Ciao {{name}},

Per accedere al tuo account {{app_name}} è stato usato un codice di recupero al posto del tuo secondo metodo di accesso. Quel codice non può essere riutilizzato. Codici di recupero inutilizzati rimasti: {{codes_left}}.

Se hai effettuato tu l'accesso, controlla i metodi di accesso e, se necessario, ottieni un nuovo set di codici di recupero dalle impostazioni del tuo account.

**Altrimenti, qualcun altro potrebbe conoscere la tua password e avere i tuoi codici di recupero.** Cambia la password nelle impostazioni del tuo account. Ottieni un nuovo set di codici di recupero per rendere inutilizzabili quelli precedenti. Se ti serve aiuto, contatta il tuo amministratore.

Un saluto,
{{app_name}}`,
		},
		"ja": {
			Subject: "ログインにリカバリーコードが使用されました",
			Body: `{{name}} 様

{{app_name}} のアカウントへのログインに、2 つ目のログイン方法の代わりにリカバリーコードが使用されました。このコードは再使用できません。未使用のリカバリーコードは残り {{codes_left}} 個です。

ご自身でログインした場合は、ログイン方法を確認し、必要に応じてアカウント設定で新しいリカバリーコードを取得してください。

**ご自身でない場合は、第三者があなたのパスワードを知っていて、リカバリーコードも持っている可能性があります**。アカウント設定でパスワードを変更してください。古いリカバリーコードを無効にするには、新しいリカバリーコードを取得してください。お困りの場合は、管理者にお問い合わせください。

{{app_name}}`,
		},
		"ko": {
			Subject: "로그인에 복구 코드가 사용되었습니다",
			Body: `{{name}} 님, 안녕하세요.

{{app_name}} 계정에 로그인할 때 두 번째 로그인 방법 대신 복구 코드가 사용되었습니다. 이 코드는 다시 사용할 수 없습니다. 사용하지 않은 복구 코드가 {{codes_left}}개 남아 있습니다.

직접 로그인하셨다면 로그인 방법을 확인하고 필요한 경우 계정 설정에서 새 복구 코드 세트를 받으세요.

**본인이 아니라면 다른 사람이 비밀번호를 알고 있으며 복구 코드도 가지고 있을 수 있습니다.** 계정 설정에서 비밀번호를 변경하세요. 기존 복구 코드가 무효화되도록 새 복구 코드 세트를 받으세요. 도움이 필요하면 관리자에게 문의하세요.

감사합니다.
{{app_name}}`,
		},
		"pl": {
			Subject: "Do logowania użyto kodu odzyskiwania",
			Body: `Dzień dobry {{name}},

Do logowania na Twoje konto w {{app_name}} użyto kodu odzyskiwania zamiast drugiej metody logowania. Tego kodu nie można użyć ponownie. Pozostałe nieużyte kody odzyskiwania: {{codes_left}}.

Jeśli to Ty, sprawdź swoje metody logowania i w razie potrzeby wygeneruj nowy zestaw kodów odzyskiwania w ustawieniach konta.

**Jeśli to nie Ty, ktoś inny może znać Twoje hasło i mieć Twoje kody odzyskiwania.** Zmień hasło w ustawieniach konta. Wygeneruj nowy zestaw kodów odzyskiwania, aby unieważnić poprzednie kody. Jeśli potrzebujesz pomocy, skontaktuj się z administratorem.

Pozdrawiamy
{{app_name}}`,
		},
		"pt-BR": {
			Subject: "Um código de recuperação foi usado para entrar",
			Body: `Olá {{name}},

Um código de recuperação foi usado no lugar do seu segundo método de acesso para entrar na sua conta {{app_name}}. Esse código não pode ser usado novamente. Códigos de recuperação sem uso restantes: {{codes_left}}.

Se foi você, confira seus métodos de acesso e, se necessário, gere um novo conjunto de códigos de recuperação nas configurações da sua conta.

**Se não foi você, outra pessoa pode saber a sua senha e ter os seus códigos de recuperação.** Altere a sua senha nas configurações da sua conta. Gere um novo conjunto de códigos de recuperação para invalidar os anteriores. Se precisar de ajuda, entre em contato com o administrador.

Atenciosamente,
{{app_name}}`,
		},
		"ru": {
			Subject: "Для входа использован код восстановления",
			Body: `Здравствуйте, {{name}}!

Для входа в ваш аккаунт в {{app_name}} вместо второго способа входа использован код восстановления. Повторно использовать этот код нельзя. Осталось неиспользованных кодов восстановления: {{codes_left}}.

Если это были вы, проверьте способы входа и при необходимости создайте новый набор кодов восстановления в настройках аккаунта.

**Если это были не вы, возможно, кто-то другой знает ваш пароль и получил доступ к вашим кодам восстановления.** Смените пароль в настройках аккаунта. Создайте новый набор кодов восстановления, чтобы прежние коды перестали действовать. Если вам нужна помощь, обратитесь к администратору.

С уважением,
{{app_name}}`,
		},
		"sw": {
			Subject: "Msimbo wa kurejesha akaunti umetumika kuingia",
			Body: `Habari {{name}},

Msimbo wa kurejesha akaunti ulitumika kuingia kwenye akaunti yako ya {{app_name}} badala ya njia yako ya pili ya kuingia. Msimbo huo hauwezi kutumika tena. Misimbo ya kurejesha akaunti ambayo haijatumika iliyobaki: {{codes_left}}.

Ikiwa ni wewe, kagua njia zako za kuingia na upate seti mpya ya misimbo ya kurejesha akaunti katika mipangilio ya akaunti yako ikihitajika.

**Ikiwa hukuwa wewe, huenda mtu mwingine anajua nenosiri lako na ana misimbo yako ya kurejesha akaunti.** Badilisha nenosiri lako katika mipangilio ya akaunti yako. Pata seti mpya ya misimbo ya kurejesha akaunti ili misimbo ya zamani isiweze kutumika tena. Ikiwa unahitaji msaada, wasiliana na msimamizi wako.

Kwa heshima,
{{app_name}}`,
		},
		"zh-Hans": {
			Subject: "已使用恢复代码登录",
			Body: `{{name}}，您好：

有人使用恢复代码代替第二种登录方式登录了您的 {{app_name}} 账户。该代码无法再次使用。还剩{{codes_left}}个未使用的恢复代码。

如果是您本人操作，请检查您的登录方式，并根据需要在账户设置中获取一组新的恢复代码。

**如果不是您本人，可能有其他人知道您的密码并持有您的恢复代码**。请在账户设置中更改密码。请获取一组新的恢复代码，使旧代码失效。如需帮助，请联系您的管理员。

{{app_name}}`,
		},
	},
}
