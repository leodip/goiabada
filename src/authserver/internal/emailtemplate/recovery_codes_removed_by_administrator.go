package emailtemplate

// RecoveryCodesRemovedByAdministrator reports deletion by an administrator.
var RecoveryCodesRemovedByAdministrator = &Email{
	ID: "recovery_codes_removed_by_administrator",
	Placeholders: []Placeholder{
		{Name: AppName}, {Name: Name},
	},
	BuiltIn: map[string]Text{
		"en": {
			Subject: "An administrator removed your recovery codes",
			Body: `Hello {{name}},

An administrator removed the recovery codes from your {{app_name}} account. You can no longer use them to sign in.

**If you weren't expecting it, contact your administrator.**

Best regards,
{{app_name}}`,
		},
		"ar": {
			Subject: "أزال أحد المسؤولين رموز الاسترداد الخاصة بك",
			Body: `مرحبًا {{name}}،

أزال أحد المسؤولين رموز الاسترداد من حسابك في {{app_name}}. لم يعد بإمكانك استخدامها لتسجيل الدخول.

**إذا لم يكن ذلك متوقعًا، يرجى التواصل مع المسؤول.**

مع أطيب التحيات،
{{app_name}}`,
		},
		"de": {
			Subject: "Die Administration hat Ihre Wiederherstellungscodes entfernt",
			Body: `Guten Tag {{name}},

Die Administration hat die Wiederherstellungscodes aus Ihrem Konto bei {{app_name}} entfernt. Sie können sich damit nicht mehr anmelden.

**Falls Sie damit nicht gerechnet haben, wenden Sie sich an Ihre Administration.**

Mit freundlichen Grüßen
{{app_name}}`,
		},
		"es": {
			Subject: "Un administrador ha eliminado tus códigos de recuperación",
			Body: `Hola, {{name}}:

Un administrador ha eliminado los códigos de recuperación de tu cuenta de {{app_name}}. Ya no puedes usarlos para iniciar sesión.

**Si no lo esperabas, contacta con tu administrador.**

Un saludo,
{{app_name}}`,
		},
		"fr": {
			Subject: "Un administrateur a supprimé vos codes de récupération",
			Body: `Bonjour {{name}},

Un administrateur a supprimé les codes de récupération de votre compte {{app_name}}. Vous ne pouvez plus les utiliser pour vous connecter.

**Si vous ne vous y attendiez pas, contactez votre administrateur.**

Cordialement,
{{app_name}}`,
		},
		"hi": {
			Subject: "एडमिन ने आपके रिकवरी कोड हटा दिए",
			Body: `नमस्ते {{name}},

एक एडमिन ने आपके {{app_name}} खाते से रिकवरी कोड हटा दिए हैं। अब इनसे लॉग इन नहीं किया जा सकता।

**अगर आपको इसकी उम्मीद नहीं थी, तो अपने एडमिन से संपर्क करें।**

धन्यवाद,
{{app_name}}`,
		},
		"id": {
			Subject: "Administrator telah menghapus kode pemulihan Anda",
			Body: `Halo {{name}},

Administrator telah menghapus kode pemulihan dari akun {{app_name}} Anda. Anda tidak dapat menggunakannya lagi untuk masuk.

**Jika Anda tidak mengharapkannya, hubungi administrator Anda.**

Salam,
{{app_name}}`,
		},
		"it": {
			Subject: "Un amministratore ha rimosso i tuoi codici di recupero",
			Body: `Ciao {{name}},

Un amministratore ha rimosso i codici di recupero dal tuo account {{app_name}}. Non puoi più usarli per accedere.

**Se non te lo aspettavi, contatta il tuo amministratore.**

Un saluto,
{{app_name}}`,
		},
		"ja": {
			Subject: "管理者がリカバリーコードを削除しました",
			Body: `{{name}} 様

管理者が {{app_name}} のアカウントからリカバリーコードを削除しました。これらのコードではログインできなくなりました。

**心当たりがない場合は、管理者にお問い合わせください**。

{{app_name}}`,
		},
		"ko": {
			Subject: "관리자가 복구 코드를 삭제했습니다",
			Body: `{{name}} 님, 안녕하세요.

관리자가 {{app_name}} 계정에서 복구 코드를 삭제했습니다. 이 코드로는 더 이상 로그인할 수 없습니다.

**알고 계신 내용이 아니라면 관리자에게 문의하세요.**

감사합니다.
{{app_name}}`,
		},
		"pl": {
			Subject: "Administrator usunął Twoje kody odzyskiwania",
			Body: `Dzień dobry {{name}},

Administrator usunął kody odzyskiwania z Twojego konta w {{app_name}}. Nie możesz się już nimi zalogować.

**Jeśli się tego nie spodziewasz, skontaktuj się z administratorem.**

Pozdrawiamy
{{app_name}}`,
		},
		"pt-BR": {
			Subject: "Um administrador removeu seus códigos de recuperação",
			Body: `Olá {{name}},

Um administrador removeu os códigos de recuperação da sua conta {{app_name}}. Você não pode mais usá-los para entrar.

**Se você não esperava por isso, entre em contato com o administrador.**

Atenciosamente,
{{app_name}}`,
		},
		"ru": {
			Subject: "Администратор удалил ваши коды восстановления",
			Body: `Здравствуйте, {{name}}!

Администратор удалил коды восстановления из вашего аккаунта в {{app_name}}. С их помощью больше нельзя войти.

**Если вы этого не ожидали, обратитесь к администратору.**

С уважением,
{{app_name}}`,
		},
		"sw": {
			Subject: "Msimamizi ameondoa misimbo yako ya kurejesha akaunti",
			Body: `Habari {{name}},

Msimamizi ameondoa misimbo ya kurejesha akaunti kwenye akaunti yako ya {{app_name}}. Huwezi tena kuitumia kuingia.

**Ikiwa hukutarajia hili, wasiliana na msimamizi wako.**

Kwa heshima,
{{app_name}}`,
		},
		"zh-Hans": {
			Subject: "管理员已移除您的恢复代码",
			Body: `{{name}}，您好：

管理员已从您的 {{app_name}} 账户中移除恢复代码。这些代码无法再用于登录。

**如果您对此并不知情，请联系您的管理员**。

{{app_name}}`,
		},
	},
}
