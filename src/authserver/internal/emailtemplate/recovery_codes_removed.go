package emailtemplate

// RecoveryCodesRemoved reports deletion by the user, including automatic deletion.
var RecoveryCodesRemoved = &Email{
	ID: "recovery_codes_removed",
	Placeholders: []Placeholder{
		{Name: AppName}, {Name: Name},
	},
	BuiltIn: map[string]Text{
		"en": {
			Subject: "Your recovery codes were removed",
			Body: `Hello {{name}},

Your recovery codes were removed from your {{app_name}} account. You can no longer use them to sign in.

**If you weren't expecting it, contact your administrator.**

Best regards,
{{app_name}}`,
		},
		"ar": {
			Subject: "تمت إزالة رموز الاسترداد الخاصة بك",
			Body: `مرحبًا {{name}}،

تمت إزالة رموز الاسترداد من حسابك في {{app_name}}. لم يعد بإمكانك استخدامها لتسجيل الدخول.

**إذا لم يكن ذلك متوقعًا، يرجى التواصل مع المسؤول.**

مع أطيب التحيات،
{{app_name}}`,
		},
		"de": {
			Subject: "Ihre Wiederherstellungscodes wurden entfernt",
			Body: `Guten Tag {{name}},

Die Wiederherstellungscodes wurden aus Ihrem Konto bei {{app_name}} entfernt. Sie können sich damit nicht mehr anmelden.

**Falls Sie damit nicht gerechnet haben, wenden Sie sich an Ihre Administration.**

Mit freundlichen Grüßen
{{app_name}}`,
		},
		"es": {
			Subject: "Se han eliminado tus códigos de recuperación",
			Body: `Hola, {{name}}:

Se han eliminado los códigos de recuperación de tu cuenta de {{app_name}}. Ya no puedes usarlos para iniciar sesión.

**Si no lo esperabas, contacta con tu administrador.**

Un saludo,
{{app_name}}`,
		},
		"fr": {
			Subject: "Vos codes de récupération ont été supprimés",
			Body: `Bonjour {{name}},

Les codes de récupération de votre compte {{app_name}} ont été supprimés. Vous ne pouvez plus les utiliser pour vous connecter.

**Si vous ne vous y attendiez pas, contactez votre administrateur.**

Cordialement,
{{app_name}}`,
		},
		"hi": {
			Subject: "आपके रिकवरी कोड हटा दिए गए",
			Body: `नमस्ते {{name}},

आपके {{app_name}} खाते से रिकवरी कोड हटा दिए गए हैं। अब इनसे लॉग इन नहीं किया जा सकता।

**अगर आपको इसकी उम्मीद नहीं थी, तो अपने एडमिन से संपर्क करें।**

धन्यवाद,
{{app_name}}`,
		},
		"id": {
			Subject: "Kode pemulihan Anda telah dihapus",
			Body: `Halo {{name}},

Kode pemulihan telah dihapus dari akun {{app_name}} Anda. Anda tidak dapat menggunakannya lagi untuk masuk.

**Jika Anda tidak mengharapkannya, hubungi administrator Anda.**

Salam,
{{app_name}}`,
		},
		"it": {
			Subject: "I tuoi codici di recupero sono stati rimossi",
			Body: `Ciao {{name}},

I codici di recupero sono stati rimossi dal tuo account {{app_name}}. Non puoi più usarli per accedere.

**Se non te lo aspettavi, contatta il tuo amministratore.**

Un saluto,
{{app_name}}`,
		},
		"ja": {
			Subject: "リカバリーコードが削除されました",
			Body: `{{name}} 様

{{app_name}} のアカウントからリカバリーコードが削除されました。これらのコードではログインできなくなりました。

**心当たりがない場合は、管理者にお問い合わせください**。

{{app_name}}`,
		},
		"ko": {
			Subject: "복구 코드가 삭제되었습니다",
			Body: `{{name}} 님, 안녕하세요.

{{app_name}} 계정에서 복구 코드가 삭제되었습니다. 이 코드로는 더 이상 로그인할 수 없습니다.

**알고 계신 내용이 아니라면 관리자에게 문의하세요.**

감사합니다.
{{app_name}}`,
		},
		"pl": {
			Subject: "Usunięto Twoje kody odzyskiwania",
			Body: `Dzień dobry {{name}},

Z Twojego konta w {{app_name}} usunięto kody odzyskiwania. Nie możesz się już nimi zalogować.

**Jeśli się tego nie spodziewasz, skontaktuj się z administratorem.**

Pozdrawiamy
{{app_name}}`,
		},
		"pt-BR": {
			Subject: "Seus códigos de recuperação foram removidos",
			Body: `Olá {{name}},

Os códigos de recuperação foram removidos da sua conta {{app_name}}. Você não pode mais usá-los para entrar.

**Se você não esperava por isso, entre em contato com o administrador.**

Atenciosamente,
{{app_name}}`,
		},
		"ru": {
			Subject: "Коды восстановления удалены",
			Body: `Здравствуйте, {{name}}!

Коды восстановления удалены из вашего аккаунта в {{app_name}}. С их помощью больше нельзя войти.

**Если вы этого не ожидали, обратитесь к администратору.**

С уважением,
{{app_name}}`,
		},
		"sw": {
			Subject: "Misimbo yako ya kurejesha akaunti imeondolewa",
			Body: `Habari {{name}},

Misimbo ya kurejesha akaunti imeondolewa kwenye akaunti yako ya {{app_name}}. Huwezi tena kuitumia kuingia.

**Ikiwa hukutarajia hili, wasiliana na msimamizi wako.**

Kwa heshima,
{{app_name}}`,
		},
		"zh-Hans": {
			Subject: "已移除恢复代码",
			Body: `{{name}}，您好：

您的 {{app_name}} 账户的恢复代码已移除。这些代码无法再用于登录。

**如果您对此并不知情，请联系您的管理员**。

{{app_name}}`,
		},
	},
}
