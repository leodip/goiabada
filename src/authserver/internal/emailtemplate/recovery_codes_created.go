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

**If you weren't expecting it, contact your administrator.**

Best regards,
{{app_name}}`,
		},
		"ar": {
			Subject: "تم إنشاء رموز الاسترداد الخاصة بك",
			Body: `مرحبًا {{name}}،

تم إنشاء مجموعة من رموز الاسترداد لحسابك في {{app_name}}.

يرجى حفظ رموز الاسترداد في مكان آمن.

**إذا لم يكن ذلك متوقعًا، يرجى التواصل مع المسؤول.**

مع أطيب التحيات،
{{app_name}}`,
		},
		"de": {
			Subject: "Ihre Wiederherstellungscodes wurden erstellt",
			Body: `Guten Tag {{name}},

Für Ihr Konto bei {{app_name}} wurde ein Satz Wiederherstellungscodes erstellt.

Bewahren Sie Ihre Wiederherstellungscodes sicher auf.

**Falls Sie damit nicht gerechnet haben, wenden Sie sich an Ihre Administration.**

Mit freundlichen Grüßen
{{app_name}}`,
		},
		"es": {
			Subject: "Se han creado tus códigos de recuperación",
			Body: `Hola, {{name}}:

Se ha creado un conjunto de códigos de recuperación para tu cuenta de {{app_name}}.

Guarda tus códigos de recuperación en un lugar seguro.

**Si no lo esperabas, contacta con tu administrador.**

Un saludo,
{{app_name}}`,
		},
		"fr": {
			Subject: "Vos codes de récupération ont été créés",
			Body: `Bonjour {{name}},

Un jeu de codes de récupération a été créé pour votre compte {{app_name}}.

Conservez vos codes de récupération en lieu sûr.

**Si vous ne vous y attendiez pas, contactez votre administrateur.**

Cordialement,
{{app_name}}`,
		},
		"hi": {
			Subject: "आपके रिकवरी कोड बनाए गए",
			Body: `नमस्ते {{name}},

आपके {{app_name}} खाते के लिए रिकवरी कोड का एक सेट बनाया गया है।

अपने रिकवरी कोड किसी सुरक्षित जगह पर रखें।

**अगर आपको इसकी उम्मीद नहीं थी, तो अपने एडमिन से संपर्क करें।**

धन्यवाद,
{{app_name}}`,
		},
		"id": {
			Subject: "Kode pemulihan Anda telah dibuat",
			Body: `Halo {{name}},

Satu set kode pemulihan telah dibuat untuk akun {{app_name}} Anda.

Simpan kode pemulihan Anda di tempat yang aman.

**Jika Anda tidak mengharapkannya, hubungi administrator Anda.**

Salam,
{{app_name}}`,
		},
		"it": {
			Subject: "I tuoi codici di recupero sono stati creati",
			Body: `Ciao {{name}},

È stato creato un set di codici di recupero per il tuo account {{app_name}}.

Conserva i codici di recupero in un luogo sicuro.

**Se non te lo aspettavi, contatta il tuo amministratore.**

Un saluto,
{{app_name}}`,
		},
		"ja": {
			Subject: "リカバリーコードが作成されました",
			Body: `{{name}} 様

{{app_name}} のアカウント用にリカバリーコードが作成されました。

リカバリーコードは安全な場所に保管してください。

**心当たりがない場合は、管理者にお問い合わせください**。

{{app_name}}`,
		},
		"ko": {
			Subject: "복구 코드가 생성되었습니다",
			Body: `{{name}} 님, 안녕하세요.

{{app_name}} 계정의 복구 코드 세트가 생성되었습니다.

복구 코드를 안전한 곳에 보관하세요.

**알고 계신 내용이 아니라면 관리자에게 문의하세요.**

감사합니다.
{{app_name}}`,
		},
		"pl": {
			Subject: "Utworzono Twoje kody odzyskiwania",
			Body: `Dzień dobry {{name}},

Dla Twojego konta w {{app_name}} utworzono zestaw kodów odzyskiwania.

Przechowuj kody odzyskiwania w bezpiecznym miejscu.

**Jeśli się tego nie spodziewasz, skontaktuj się z administratorem.**

Pozdrawiamy
{{app_name}}`,
		},
		"pt-BR": {
			Subject: "Seus códigos de recuperação foram criados",
			Body: `Olá {{name}},

Um conjunto de códigos de recuperação foi criado para a sua conta {{app_name}}.

Guarde os códigos de recuperação em um lugar seguro.

**Se você não esperava por isso, entre em contato com o administrador.**

Atenciosamente,
{{app_name}}`,
		},
		"ru": {
			Subject: "Коды восстановления созданы",
			Body: `Здравствуйте, {{name}}!

Для вашего аккаунта в {{app_name}} создан набор кодов восстановления.

Храните коды восстановления в надежном месте.

**Если вы этого не ожидали, обратитесь к администратору.**

С уважением,
{{app_name}}`,
		},
		"sw": {
			Subject: "Misimbo yako ya kurejesha akaunti imeundwa",
			Body: `Habari {{name}},

Seti ya misimbo ya kurejesha akaunti imeundwa kwa ajili ya akaunti yako ya {{app_name}}.

Weka misimbo yako ya kurejesha akaunti mahali salama.

**Ikiwa hukutarajia hili, wasiliana na msimamizi wako.**

Kwa heshima,
{{app_name}}`,
		},
		"zh-Hans": {
			Subject: "已生成恢复代码",
			Body: `{{name}}，您好：

已为您的 {{app_name}} 账户生成一组恢复代码。

请妥善保管您的恢复代码。

**如果您对此并不知情，请联系您的管理员**。

{{app_name}}`,
		},
	},
}
