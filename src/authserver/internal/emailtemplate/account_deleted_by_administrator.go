package emailtemplate

// AccountDeletedByAdministrator tells a user an administrator deleted their account, naming no
// administrator.
var AccountDeletedByAdministrator = &Email{
	ID: "account_deleted_by_administrator",
	Placeholders: []Placeholder{
		{Name: AppName}, {Name: Name},
	},
	BuiltIn: map[string]Text{
		"en": {
			Subject: "An administrator deleted your account",
			Body: `Hello {{name}},

An administrator deleted your {{app_name}} account. You can no longer sign in with it.

If you didn't expect this, contact your administrator.

Best regards,
{{app_name}}`,
		},
		"ar": {
			Subject: "قام أحد المسؤولين بحذف حسابك",
			Body: `مرحبًا {{name}}،

قام أحد المسؤولين بحذف حسابك في {{app_name}}. لم يعد بالإمكان تسجيل الدخول به.

إذا كان ذلك غير متوقع، يرجى التواصل مع المسؤول.

مع أطيب التحيات،
{{app_name}}`,
		},
		"de": {
			Subject: "Ihr Konto wurde von der Administration gelöscht",
			Body: `Guten Tag {{name}},

die Administration hat Ihr Konto bei {{app_name}} gelöscht. Sie können sich damit nicht mehr anmelden.

Falls Sie damit nicht gerechnet haben, wenden Sie sich an Ihre Administration.

Mit freundlichen Grüßen
{{app_name}}`,
		},
		"es": {
			Subject: "Un administrador ha eliminado tu cuenta",
			Body: `Hola, {{name}}:

Un administrador ha eliminado tu cuenta de {{app_name}}. Ya no puedes iniciar sesión con ella.

Si no lo esperabas, contacta con tu administrador.

Un saludo,
{{app_name}}`,
		},
		"fr": {
			Subject: "Un administrateur a supprimé votre compte",
			Body: `Bonjour {{name}},

Un administrateur a supprimé votre compte {{app_name}}. Vous ne pouvez plus vous y connecter.

Si vous ne vous y attendiez pas, contactez votre administrateur.

Cordialement,
{{app_name}}`,
		},
		"hi": {
			Subject: "एक एडमिन ने आपका खाता मिटा दिया है",
			Body: `नमस्ते {{name}},

एक एडमिन ने आपका {{app_name}} खाता मिटा दिया है। अब इस खाते से लॉग इन नहीं किया जा सकता।

अगर आपको इसकी उम्मीद नहीं थी, तो अपने एडमिन से संपर्क करें।

धन्यवाद,
{{app_name}}`,
		},
		"id": {
			Subject: "Administrator telah menghapus akun Anda",
			Body: `Halo {{name}},

Administrator telah menghapus akun {{app_name}} Anda. Anda tidak dapat lagi masuk dengan akun tersebut.

Jika Anda tidak mengharapkan hal ini, hubungi administrator Anda.

Salam,
{{app_name}}`,
		},
		//nolint:misspell // the it text: "eliminato" is Italian, not a misspelling of "elimination"
		"it": {
			Subject: "Un amministratore ha eliminato il tuo account",
			Body: `Ciao {{name}},

Un amministratore ha eliminato il tuo account {{app_name}}. Non puoi più accedere con questo account.

Se non te lo aspettavi, contatta il tuo amministratore.

Un saluto,
{{app_name}}`,
		},
		"ja": {
			Subject: "管理者があなたのアカウントを削除しました",
			Body: `{{name}} 様

管理者が {{app_name}} のアカウントを削除しました。このアカウントではログインできなくなりました。

心当たりがない場合は、管理者にお問い合わせください。

{{app_name}}`,
		},
		"ko": {
			Subject: "관리자가 계정을 삭제했습니다",
			Body: `{{name}} 님, 안녕하세요.

관리자가 {{app_name}} 계정을 삭제했습니다. 이제 이 계정으로 로그인할 수 없습니다.

알고 계신 내용이 아니라면 관리자에게 문의하세요.

감사합니다.
{{app_name}}`,
		},
		"pl": {
			Subject: "Administrator usunął Twoje konto",
			Body: `Dzień dobry {{name}},

Administrator usunął Twoje konto w {{app_name}}. Nie możesz się już na nie zalogować.

Jeśli się tego nie spodziewasz, skontaktuj się z administratorem.

Pozdrawiamy
{{app_name}}`,
		},
		"pt-BR": {
			Subject: "Um administrador excluiu a sua conta",
			Body: `Olá {{name}},

Um administrador excluiu a sua conta {{app_name}}. Você não pode mais entrar com ela.

Se você não esperava por isso, entre em contato com o administrador.

Atenciosamente,
{{app_name}}`,
		},
		"ru": {
			Subject: "Администратор удалил ваш аккаунт",
			Body: `Здравствуйте, {{name}}!

Администратор удалил ваш аккаунт в {{app_name}}. Войти в него больше нельзя.

Если вы этого не ожидали, обратитесь к администратору.

С уважением,
{{app_name}}`,
		},
		"sw": {
			Subject: "Msimamizi amefuta akaunti yako",
			Body: "Habari {{name}},\n\n" +
				"Msimamizi amefuta akaunti yako ya {{app_name}}. Huwezi tena kuingia nayo.\n\n" +
				"Ikiwa hukutarajia hili, wasiliana na msimamizi wako.\n\n" +
				"Kwa heshima,\n{{app_name}}",
		},
		"zh-Hans": {
			Subject: "管理员删除了您的账户",
			Body: `{{name}}，您好：

管理员删除了您的 {{app_name}} 账户。您无法再使用该账户登录。

如果您对此并不知情，请联系您的管理员。

{{app_name}}`,
		},
	},
}
