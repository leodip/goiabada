package emailtemplate

// RecoveryCodesLockout reports that too many failed attempts disabled recovery codes.
var RecoveryCodesLockout = &Email{
	ID: "recovery_codes_lockout",
	Placeholders: []Placeholder{
		{Name: AppName}, {Name: Name},
	},
	BuiltIn: map[string]Text{
		"en": {
			Subject: "Your recovery codes were disabled",
			Body: `Hello {{name}},

Recovery codes for your {{app_name}} account were disabled after 100 unsuccessful attempts in a row. Even valid recovery codes are no longer accepted.

Change your password in your account settings.

**If you weren't expecting it, contact your administrator.**

Best regards,
{{app_name}}`,
		},
		"ar": {
			Subject: "تم تعطيل رموز الاسترداد الخاصة بك",
			Body: `مرحبًا {{name}}،

تم تعطيل رموز الاسترداد لحسابك في {{app_name}} بعد 100 محاولة فاشلة متتالية. لم تعد رموز الاسترداد مقبولة حتى لو كانت صحيحة.

يرجى تغيير كلمة المرور في إعدادات حسابك.

**إذا لم يكن ذلك متوقعًا، يرجى التواصل مع المسؤول.**

مع أطيب التحيات،
{{app_name}}`,
		},
		"de": {
			Subject: "Ihre Wiederherstellungscodes wurden deaktiviert",
			Body: `Guten Tag {{name}},

Nach 100 Fehlversuchen in Folge wurden die Wiederherstellungscodes für Ihr Konto bei {{app_name}} deaktiviert. Auch gültige Wiederherstellungscodes werden nicht mehr akzeptiert.

Ändern Sie Ihr Passwort in Ihren Kontoeinstellungen.

**Falls Sie damit nicht gerechnet haben, wenden Sie sich an Ihre Administration.**

Mit freundlichen Grüßen
{{app_name}}`,
		},
		"es": {
			Subject: "Se han bloqueado tus códigos de recuperación",
			Body: `Hola, {{name}}:

Los códigos de recuperación de tu cuenta de {{app_name}} se han bloqueado tras 100 intentos fallidos consecutivos. Ya no se aceptan ni siquiera los códigos de recuperación válidos.

Cambia tu contraseña en la configuración de tu cuenta.

**Si no lo esperabas, contacta con tu administrador.**

Un saludo,
{{app_name}}`,
		},
		"fr": {
			Subject: "Vos codes de récupération ont été bloqués",
			Body: `Bonjour {{name}},

Les codes de récupération de votre compte {{app_name}} ont été bloqués après 100 échecs consécutifs. Même les codes de récupération valides ne sont plus acceptés.

Changez votre mot de passe dans les paramètres de votre compte.

**Si vous ne vous y attendiez pas, contactez votre administrateur.**

Cordialement,
{{app_name}}`,
		},
		"hi": {
			Subject: "आपके रिकवरी कोड बंद कर दिए गए",
			Body: `नमस्ते {{name}},

लगातार 100 असफल कोशिशों के बाद आपके {{app_name}} खाते के रिकवरी कोड बंद कर दिए गए हैं। अब सही रिकवरी कोड भी स्वीकार नहीं किए जाते।

खाता सेटिंग में अपना पासवर्ड बदलें।

**अगर आपको इसकी उम्मीद नहीं थी, तो अपने एडमिन से संपर्क करें।**

धन्यवाद,
{{app_name}}`,
		},
		"id": {
			Subject: "Kode pemulihan Anda dinonaktifkan",
			Body: `Halo {{name}},

Kode pemulihan akun {{app_name}} Anda dinonaktifkan setelah 100 percobaan gagal berturut-turut. Kode pemulihan yang benar pun tidak lagi diterima.

Ubah kata sandi Anda di pengaturan akun.

**Jika Anda tidak mengharapkannya, hubungi administrator Anda.**

Salam,
{{app_name}}`,
		},
		"it": {
			Subject: "I tuoi codici di recupero sono stati bloccati",
			Body: `Ciao {{name}},

I codici di recupero del tuo account {{app_name}} sono stati bloccati dopo 100 tentativi consecutivi non riusciti. Anche i codici di recupero validi vengono rifiutati.

Cambia la password nelle impostazioni del tuo account.

**Se non te lo aspettavi, contatta il tuo amministratore.**

Un saluto,
{{app_name}}`,
		},
		"ja": {
			Subject: "リカバリーコードが無効になりました",
			Body: `{{name}} 様

試行が 100 回連続で失敗したため、{{app_name}} のアカウントのリカバリーコードが無効になりました。正しいリカバリーコードも使用できません。

アカウント設定でパスワードを変更してください。

**心当たりがない場合は、管理者にお問い合わせください**。

{{app_name}}`,
		},
		"ko": {
			Subject: "복구 코드 사용이 중지되었습니다",
			Body: `{{name}} 님, 안녕하세요.

100회 연속으로 시도에 실패하여 {{app_name}} 계정의 복구 코드 사용이 중지되었습니다. 올바른 복구 코드도 더 이상 사용할 수 없습니다.

계정 설정에서 비밀번호를 변경하세요.

**알고 계신 내용이 아니라면 관리자에게 문의하세요.**

감사합니다.
{{app_name}}`,
		},
		"pl": {
			Subject: "Wyłączono Twoje kody odzyskiwania",
			Body: `Dzień dobry {{name}},

Po 100 nieudanych próbach z rzędu wyłączono kody odzyskiwania do Twojego konta w {{app_name}}. Nawet poprawne kody odzyskiwania nie są już akceptowane.

Zmień hasło w ustawieniach konta.

**Jeśli się tego nie spodziewasz, skontaktuj się z administratorem.**

Pozdrawiamy
{{app_name}}`,
		},
		"pt-BR": {
			Subject: "Seus códigos de recuperação foram desativados",
			Body: `Olá {{name}},

Os códigos de recuperação da sua conta {{app_name}} foram desativados após 100 tentativas consecutivas sem sucesso. Mesmo os códigos de recuperação corretos não são mais aceitos.

Altere a sua senha nas configurações da sua conta.

**Se você não esperava por isso, entre em contato com o administrador.**

Atenciosamente,
{{app_name}}`,
		},
		"ru": {
			Subject: "Коды восстановления отключены",
			Body: `Здравствуйте, {{name}}!

После 100 неудачных попыток подряд коды восстановления для вашего аккаунта в {{app_name}} отключены. Даже верные коды восстановления больше не принимаются.

Смените пароль в настройках аккаунта.

**Если вы этого не ожидали, обратитесь к администратору.**

С уважением,
{{app_name}}`,
		},
		"sw": {
			Subject: "Misimbo yako ya kurejesha akaunti imezimwa",
			Body: `Habari {{name}},

Baada ya majaribio 100 mfululizo kushindikana, misimbo ya kurejesha akaunti yako ya {{app_name}} imezimwa. Hata misimbo sahihi ya kurejesha akaunti haikubaliki tena.

Badilisha nenosiri lako katika mipangilio ya akaunti yako.

**Ikiwa hukutarajia hili, wasiliana na msimamizi wako.**

Kwa heshima,
{{app_name}}`,
		},
		"zh-Hans": {
			Subject: "恢复代码已停用",
			Body: `{{name}}，您好：

由于连续 100 次尝试失败，您的 {{app_name}} 账户的恢复代码已停用。即使是正确的恢复代码也不再被接受。

请在账户设置中更改密码。

**如果您对此并不知情，请联系您的管理员**。

{{app_name}}`,
		},
	},
}
