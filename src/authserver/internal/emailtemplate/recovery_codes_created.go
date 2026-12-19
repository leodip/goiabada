package emailtemplate

// RecoveryCodesCreated reports a new set, including automatic creation on first enrollment.
var RecoveryCodesCreated = &Email{
	ID: "recovery_codes_created",
	Placeholders: []Placeholder{
		{Name: AppName}, {Name: Name},
	},
	BuiltIn: map[string]Text{
		"en": {
			Subject: "Your recovery codes were created",
			Body: `Hello {{name}},

A set of recovery codes was created for your {{app_name}} account.

Keep your recovery codes somewhere safe.

**If you weren't expecting this, someone else may know your password.** Change your password in your account settings. Get a new set of recovery codes to invalidate the old ones. If you need help, contact your administrator.

Best regards,
{{app_name}}`,
		},
		"ar": {
			Subject: "تم إنشاء رموز الاسترداد الخاصة بك",
			Body: `مرحبًا {{name}}،

تم إنشاء مجموعة من رموز الاسترداد لحسابك في {{app_name}}.

يرجى حفظ رموز الاسترداد في مكان آمن.

**إذا لم يكن ذلك متوقعًا، فقد يكون شخص آخر يعرف كلمة المرور الخاصة بك.** يرجى تغيير كلمة المرور في إعدادات حسابك. يرجى الحصول على مجموعة جديدة من رموز الاسترداد لإبطال الرموز القديمة. إذا احتجت إلى مساعدة، يرجى التواصل مع المسؤول.

مع أطيب التحيات،
{{app_name}}`,
		},
		"de": {
			Subject: "Ihre Wiederherstellungscodes wurden erstellt",
			Body: `Guten Tag {{name}},

Für Ihr Konto bei {{app_name}} wurde ein Satz Wiederherstellungscodes erstellt.

Bewahren Sie Ihre Wiederherstellungscodes sicher auf.

**Falls Sie damit nicht gerechnet haben, kennt möglicherweise jemand Ihr Passwort.** Ändern Sie Ihr Passwort in Ihren Kontoeinstellungen. Erstellen Sie einen neuen Satz Wiederherstellungscodes, damit die bisherigen Codes ungültig werden. Falls Sie Hilfe benötigen, wenden Sie sich an Ihre Administration.

Mit freundlichen Grüßen
{{app_name}}`,
		},
		"es": {
			Subject: "Se han creado tus códigos de recuperación",
			Body: `Hola, {{name}}:

Se ha creado un conjunto de códigos de recuperación para tu cuenta de {{app_name}}.

Guarda tus códigos de recuperación en un lugar seguro.

**Si no lo esperabas, puede que otra persona conozca tu contraseña.** Cambia tu contraseña en la configuración de tu cuenta. Obtén un nuevo conjunto de códigos de recuperación para invalidar los anteriores. Si necesitas ayuda, contacta con tu administrador.

Un saludo,
{{app_name}}`,
		},
		"fr": {
			Subject: "Vos codes de récupération ont été créés",
			Body: `Bonjour {{name}},

Un jeu de codes de récupération a été créé pour votre compte {{app_name}}.

Conservez vos codes de récupération en lieu sûr.

**Si vous ne vous y attendiez pas, une autre personne connaît peut-être votre mot de passe.** Changez votre mot de passe dans les paramètres de votre compte. Obtenez un nouveau jeu de codes de récupération pour invalider les anciens. Si vous avez besoin d’aide, contactez votre administrateur.

Cordialement,
{{app_name}}`,
		},
		"hi": {
			Subject: "आपके रिकवरी कोड बनाए गए",
			Body: `नमस्ते {{name}},

आपके {{app_name}} खाते के लिए रिकवरी कोड का एक सेट बनाया गया है।

अपने रिकवरी कोड किसी सुरक्षित जगह पर रखें।

**अगर आपको इसकी उम्मीद नहीं थी, तो हो सकता है कि किसी और को आपका पासवर्ड पता हो।** खाता सेटिंग में अपना पासवर्ड बदलें। पुराने रिकवरी कोड अमान्य करने के लिए नया सेट लें। अगर आपको मदद चाहिए, तो अपने एडमिन से संपर्क करें।

धन्यवाद,
{{app_name}}`,
		},
		"id": {
			Subject: "Kode pemulihan Anda telah dibuat",
			Body: `Halo {{name}},

Satu set kode pemulihan telah dibuat untuk akun {{app_name}} Anda.

Simpan kode pemulihan Anda di tempat yang aman.

**Jika Anda tidak mengharapkannya, orang lain mungkin mengetahui kata sandi Anda.** Ubah kata sandi Anda di pengaturan akun. Dapatkan satu set kode pemulihan baru agar kode lama tidak berlaku lagi. Jika perlu bantuan, hubungi administrator Anda.

Salam,
{{app_name}}`,
		},
		"it": {
			Subject: "I tuoi codici di recupero sono stati creati",
			Body: `Ciao {{name}},

È stato creato un set di codici di recupero per il tuo account {{app_name}}.

Conserva i codici di recupero in un luogo sicuro.

**Se non te lo aspettavi, qualcun altro potrebbe conoscere la tua password.** Cambia la password nelle impostazioni del tuo account. Ottieni un nuovo set di codici di recupero per rendere inutilizzabili quelli precedenti. Se ti serve aiuto, contatta il tuo amministratore.

Un saluto,
{{app_name}}`,
		},
		"ja": {
			Subject: "リカバリーコードが作成されました",
			Body: `{{name}} 様

{{app_name}} のアカウント用にリカバリーコードが作成されました。

リカバリーコードは安全な場所に保管してください。

**心当たりがない場合は、第三者があなたのパスワードを知っている可能性があります**。アカウント設定でパスワードを変更してください。古いリカバリーコードを無効にするには、新しいリカバリーコードを取得してください。お困りの場合は、管理者にお問い合わせください。

{{app_name}}`,
		},
		"ko": {
			Subject: "복구 코드가 생성되었습니다",
			Body: `{{name}} 님, 안녕하세요.

{{app_name}} 계정의 복구 코드 세트가 생성되었습니다.

복구 코드를 안전한 곳에 보관하세요.

**알고 계신 내용이 아니라면 다른 사람이 비밀번호를 알고 있을 수 있습니다.** 계정 설정에서 비밀번호를 변경하세요. 기존 복구 코드가 무효화되도록 새 복구 코드 세트를 받으세요. 도움이 필요하면 관리자에게 문의하세요.

감사합니다.
{{app_name}}`,
		},
		"pl": {
			Subject: "Utworzono Twoje kody odzyskiwania",
			Body: `Dzień dobry {{name}},

Dla Twojego konta w {{app_name}} utworzono zestaw kodów odzyskiwania.

Przechowuj kody odzyskiwania w bezpiecznym miejscu.

**Jeśli się tego nie spodziewasz, ktoś inny może znać Twoje hasło.** Zmień hasło w ustawieniach konta. Wygeneruj nowy zestaw kodów odzyskiwania, aby unieważnić poprzednie kody. Jeśli potrzebujesz pomocy, skontaktuj się z administratorem.

Pozdrawiamy
{{app_name}}`,
		},
		"pt-BR": {
			Subject: "Seus códigos de recuperação foram criados",
			Body: `Olá {{name}},

Um conjunto de códigos de recuperação foi criado para a sua conta {{app_name}}.

Guarde os códigos de recuperação em um lugar seguro.

**Se você não esperava por isso, outra pessoa pode saber a sua senha.** Altere a sua senha nas configurações da sua conta. Gere um novo conjunto de códigos de recuperação para invalidar os anteriores. Se precisar de ajuda, entre em contato com o administrador.

Atenciosamente,
{{app_name}}`,
		},
		"ru": {
			Subject: "Коды восстановления созданы",
			Body: `Здравствуйте, {{name}}!

Для вашего аккаунта в {{app_name}} создан набор кодов восстановления.

Храните коды восстановления в надежном месте.

**Если вы этого не ожидали, возможно, кто-то другой знает ваш пароль.** Смените пароль в настройках аккаунта. Создайте новый набор кодов восстановления, чтобы прежние коды перестали действовать. Если вам нужна помощь, обратитесь к администратору.

С уважением,
{{app_name}}`,
		},
		"sw": {
			Subject: "Misimbo yako ya kurejesha akaunti imeundwa",
			Body: `Habari {{name}},

Seti ya misimbo ya kurejesha akaunti imeundwa kwa ajili ya akaunti yako ya {{app_name}}.

Weka misimbo yako ya kurejesha akaunti mahali salama.

**Ikiwa hukutarajia hili, huenda mtu mwingine anajua nenosiri lako.** Badilisha nenosiri lako katika mipangilio ya akaunti yako. Pata seti mpya ya misimbo ya kurejesha akaunti ili misimbo ya zamani isiweze kutumika tena. Ikiwa unahitaji msaada, wasiliana na msimamizi wako.

Kwa heshima,
{{app_name}}`,
		},
		"zh-Hans": {
			Subject: "已生成恢复代码",
			Body: `{{name}}，您好：

已为您的 {{app_name}} 账户生成一组恢复代码。

请妥善保管您的恢复代码。

**如果您对此并不知情，可能有其他人知道您的密码**。请在账户设置中更改密码。请获取一组新的恢复代码，使旧代码失效。如需帮助，请联系您的管理员。

{{app_name}}`,
		},
	},
}
