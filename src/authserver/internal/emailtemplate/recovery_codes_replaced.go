package emailtemplate

// RecoveryCodesReplaced tells a user a new set of recovery codes was made on the Account pages,
// which voids the old set.
var RecoveryCodesReplaced = &Email{
	ID: "recovery_codes_replaced",
	Placeholders: []Placeholder{
		{Name: AppName}, {Name: Name},
	},
	BuiltIn: map[string]Text{
		"en": {
			Subject: "Your recovery codes were replaced",
			Body: `Hello {{name}},

A new set of recovery codes was made for your {{app_name}} account from your account settings. Your previous recovery codes no longer work, used or not.

If you made it, you don't need to do anything. Keep the new codes somewhere safe.

**If you didn't, someone else may know your password.** Choose a new password with "Forgot your password?" on the sign-in page, then sign in and get a new set of recovery codes in your account settings, or contact your administrator.

Best regards,
{{app_name}}`,
		},
		"ar": {
			Subject: "تم استبدال رموز الاسترداد",
			Body: `مرحبًا {{name}}،

تم إنشاء مجموعة جديدة من رموز الاسترداد لحسابك في {{app_name}} من إعدادات حسابك. لم يعد بالإمكان استخدام رموز الاسترداد السابقة، سواء تم استخدامها أم لا.

إذا كان ذلك منك، فلا حاجة إلى أي إجراء. يرجى حفظ الرموز الجديدة في مكان آمن.

**إذا لم يكن ذلك منك، فقد يكون شخص آخر يعرف كلمة المرور الخاصة بك.** يرجى اختيار كلمة مرور جديدة عبر "نسيت كلمة المرور؟" في صفحة تسجيل الدخول، ثم تسجيل الدخول وإنشاء مجموعة جديدة من رموز الاسترداد في إعدادات حسابك، أو التواصل مع المسؤول.

مع أطيب التحيات،
{{app_name}}`,
		},
		"de": {
			Subject: "Ihre Wiederherstellungscodes wurden ersetzt",
			Body: `Guten Tag {{name}},

für Ihr Konto bei {{app_name}} wurde in Ihren Kontoeinstellungen ein neuer Satz Wiederherstellungscodes erstellt. Ihre bisherigen Wiederherstellungscodes funktionieren nicht mehr, ob benutzt oder nicht.

Falls Sie ihn selbst erstellt haben, brauchen Sie nichts zu tun. Bewahren Sie die neuen Codes sicher auf.

**Andernfalls kennt möglicherweise jemand Ihr Passwort.** Wählen Sie auf der Anmeldeseite über „Passwort vergessen?“ ein neues Passwort, melden Sie sich dann an und erstellen Sie in Ihren Kontoeinstellungen einen neuen Satz Wiederherstellungscodes. Sie können sich auch an Ihre Administration wenden.

Mit freundlichen Grüßen
{{app_name}}`,
		},
		"es": {
			Subject: "Se han sustituido tus códigos de recuperación",
			Body: `Hola, {{name}}:

Se ha creado un nuevo conjunto de códigos de recuperación para tu cuenta de {{app_name}} desde la configuración de tu cuenta. Tus códigos de recuperación anteriores ya no sirven, los hayas usado o no.

Si lo has creado tú, no necesitas hacer nada. Guarda los códigos nuevos en un lugar seguro.

**Si no has sido tú, puede que otra persona conozca tu contraseña.** Elige una contraseña nueva con «¿Olvidaste tu contraseña?» en la página de inicio de sesión. Después, inicia sesión y crea un nuevo conjunto de códigos de recuperación en la configuración de tu cuenta, o contacta con tu administrador.

Un saludo,
{{app_name}}`,
		},
		"fr": {
			Subject: "Vos codes de récupération ont été remplacés",
			Body: `Bonjour {{name}},

Un nouveau jeu de codes de récupération a été créé pour votre compte {{app_name}} depuis les paramètres de votre compte. Vos anciens codes de récupération ne fonctionnent plus, qu’ils aient été utilisés ou non.

Si vous l’avez créé, vous n’avez rien à faire. Conservez les nouveaux codes en lieu sûr.

**Sinon, une autre personne connaît peut-être votre mot de passe.** Choisissez un nouveau mot de passe avec « Mot de passe oublié ? » sur la page de connexion, puis connectez-vous et créez un nouveau jeu de codes de récupération dans les paramètres de votre compte, ou contactez votre administrateur.

Cordialement,
{{app_name}}`,
		},
		"hi": {
			Subject: "आपके रिकवरी कोड बदल दिए गए हैं",
			Body: `नमस्ते {{name}},

खाता सेटिंग से आपके {{app_name}} खाते के लिए रिकवरी कोड का एक नया सेट बनाया गया है। आपके पिछले रिकवरी कोड अब काम नहीं करते, चाहे उनका उपयोग हुआ हो या नहीं।

अगर इसे आपने बनाया है, तो कुछ और करने की ज़रूरत नहीं है। नए कोड किसी सुरक्षित जगह रखें।

**अगर इसे आपने नहीं बनाया है, तो हो सकता है कि किसी और को आपका पासवर्ड पता हो।** लॉग इन पेज पर "पासवर्ड याद नहीं है?" से नया पासवर्ड चुनें, फिर लॉग इन करके खाता सेटिंग में रिकवरी कोड का नया सेट लें, या अपने एडमिन से संपर्क करें।

धन्यवाद,
{{app_name}}`,
		},
		"id": {
			Subject: "Kode pemulihan Anda telah diganti",
			Body: `Halo {{name}},

Satu set kode pemulihan baru telah dibuat untuk akun {{app_name}} Anda dari pengaturan akun Anda. Kode pemulihan Anda sebelumnya tidak lagi berlaku, baik yang sudah digunakan maupun belum.

Jika Anda yang membuatnya, Anda tidak perlu melakukan apa pun. Simpan kode baru tersebut di tempat yang aman.

**Jika bukan Anda, orang lain mungkin mengetahui kata sandi Anda.** Pilih kata sandi baru melalui "Lupa kata sandi?" di halaman masuk, lalu masuk dan buat satu set kode pemulihan baru di pengaturan akun Anda, atau hubungi administrator Anda.

Salam,
{{app_name}}`,
		},
		"it": {
			Subject: "I tuoi codici di recupero sono stati sostituiti",
			Body: `Ciao {{name}},

Dalle impostazioni del tuo account {{app_name}} è stato creato un nuovo set di codici di recupero. I codici di recupero precedenti non funzionano più, usati o no.

Se l'hai creato tu, non devi fare nulla. Conserva i nuovi codici in un posto sicuro.

**Altrimenti, qualcun altro potrebbe conoscere la tua password.** Scegli una nuova password con «Hai dimenticato la password?» nella pagina di accesso, poi accedi e crea un nuovo set di codici di recupero dalle impostazioni del tuo account, oppure contatta il tuo amministratore.

Un saluto,
{{app_name}}`,
		},
		"ja": {
			Subject: "リカバリーコードが再発行されました",
			Body: `{{name}} 様

{{app_name}} のアカウントの新しいリカバリーコードが、アカウント設定から発行されました。以前のリカバリーコードは、使用済みかどうかにかかわらず使用できなくなりました。

ご自身で発行した場合は、対応は不要です。新しいコードは安全な場所に保管してください。

**ご自身で行っていない場合は、第三者があなたのパスワードを知っている可能性があります**。ログインページの「パスワードをお忘れですか？」から新しいパスワードを設定し、ログインしてアカウント設定で新しいリカバリーコードを取得するか、管理者にお問い合わせください。

{{app_name}}`,
		},
		"ko": {
			Subject: "복구 코드가 교체되었습니다",
			Body: `{{name}} 님, 안녕하세요.

계정 설정에서 {{app_name}} 계정의 새 복구 코드 세트가 만들어졌습니다. 이전 복구 코드는 사용 여부와 관계없이 더 이상 사용할 수 없습니다.

직접 만드셨다면 따로 조치하실 필요가 없습니다. 새 코드는 안전한 곳에 보관하세요.

**직접 만들지 않으셨다면 다른 사람이 비밀번호를 알고 있을 수 있습니다.** 로그인 페이지의 ‘비밀번호를 잊으셨습니까?’에서 새 비밀번호를 설정한 다음, 로그인하여 계정 설정에서 새 복구 코드 세트를 받거나 관리자에게 문의하세요.

감사합니다.
{{app_name}}`,
		},
		//nolint:misspell // the pl text: "nowe" is Polish, not a misspelling of "now"
		"pl": {
			Subject: "Zastąpiono Twoje kody odzyskiwania",
			Body: `Dzień dobry {{name}},

W ustawieniach Twojego konta w {{app_name}} utworzono nowy zestaw kodów odzyskiwania. Poprzednie kody odzyskiwania już nie działają, niezależnie od tego, czy zostały użyte.

Jeśli to Ty, nie musisz nic robić. Przechowuj nowe kody w bezpiecznym miejscu.

**Jeśli nie, ktoś inny może znać Twoje hasło.** Ustaw nowe hasło za pomocą linku „Nie pamiętasz hasła?” na stronie logowania, a potem zaloguj się i utwórz nowy zestaw kodów odzyskiwania w ustawieniach konta albo skontaktuj się z administratorem.

Pozdrawiamy
{{app_name}}`,
		},
		"pt-BR": {
			Subject: "Seus códigos de recuperação foram substituídos",
			Body: `Olá {{name}},

Um novo conjunto de códigos de recuperação foi gerado para a sua conta {{app_name}} nas configurações da sua conta. Os seus códigos de recuperação anteriores não funcionam mais, usados ou não.

Se foi você quem o gerou, não é preciso fazer nada. Guarde os novos códigos em um lugar seguro.

**Se não foi você, outra pessoa pode saber a sua senha.** Escolha uma nova senha em "Esqueceu sua senha?" na página de entrada, depois entre na sua conta e gere um novo conjunto de códigos de recuperação nas configurações da sua conta, ou entre em contato com o administrador.

Atenciosamente,
{{app_name}}`,
		},
		"ru": {
			Subject: "Ваши коды восстановления заменены",
			Body: `Здравствуйте, {{name}}!

В настройках вашего аккаунта в {{app_name}} создан новый набор кодов восстановления. Прежние коды восстановления больше не действуют, даже неиспользованные.

Если набор создали вы, ничего делать не нужно. Храните новые коды в надежном месте.

**Если нет, возможно, ваш пароль известен кому-то еще.** Задайте новый пароль через ссылку «Забыли пароль?» на странице входа, затем войдите и создайте новый набор кодов восстановления в настройках аккаунта или обратитесь к администратору.

С уважением,
{{app_name}}`,
		},
		"sw": {
			Subject: "Misimbo yako ya kurejesha akaunti imebadilishwa",
			Body: "Habari {{name}},\n\n" +
				"Seti mpya ya misimbo ya kurejesha akaunti imetengenezwa kwa akaunti yako ya {{app_name}} kutoka kwenye mipangilio ya akaunti yako. Misimbo yako ya awali ya kurejesha akaunti haifanyi kazi tena, iwe ilitumika au la.\n\n" +
				"Ikiwa uliitengeneza mwenyewe, huhitaji kufanya chochote. Hifadhi misimbo mipya mahali salama.\n\n" +
				"**Ikiwa hukufanya hivyo, huenda mtu mwingine anajua nenosiri lako.** Chagua nenosiri jipya kupitia \"Umesahau nenosiri?\" kwenye ukurasa wa kuingia, kisha ingia na upate seti mpya ya misimbo ya kurejesha akaunti katika mipangilio ya akaunti yako, au wasiliana na msimamizi wako.\n\n" +
				"Kwa heshima,\n{{app_name}}",
		},
		"zh-Hans": {
			Subject: "您的恢复代码已更换",
			Body: `{{name}}，您好：

已通过账户设置为您的 {{app_name}} 账户生成一组新的恢复代码。您之前的恢复代码无论是否使用过，都已失效。

如果是您本人生成的，则无需进行任何操作。请将新的恢复代码保存在安全的地方。

**如果不是您本人操作，可能有其他人知道您的密码**。请在登录页面通过“忘记密码？”设置新密码，然后登录并在账户设置中获取一组新的恢复代码，或联系您的管理员。

{{app_name}}`,
		},
	},
}
