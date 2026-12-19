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

**If you weren't expecting this, someone else may know your password.** Change your password in your account settings. If you need help, contact your administrator.

To use recovery codes again, get a new set in your account settings.

Best regards,
{{app_name}}`,
		},
		"ar": {
			Subject: "تم تعطيل رموز الاسترداد الخاصة بك",
			Body: `مرحبًا {{name}}،

تم تعطيل رموز الاسترداد لحسابك في {{app_name}} بعد 100 محاولة فاشلة متتالية. لم تعد رموز الاسترداد مقبولة حتى لو كانت صحيحة.

**إذا لم يكن ذلك متوقعًا، فقد يكون شخص آخر يعرف كلمة المرور الخاصة بك.** يرجى تغيير كلمة المرور في إعدادات حسابك. إذا احتجت إلى مساعدة، يرجى التواصل مع المسؤول.

لاستخدام رموز الاسترداد مرة أخرى، يرجى الحصول على مجموعة جديدة من إعدادات حسابك.

مع أطيب التحيات،
{{app_name}}`,
		},
		"de": {
			Subject: "Ihre Wiederherstellungscodes wurden deaktiviert",
			Body: `Guten Tag {{name}},

Nach 100 Fehlversuchen in Folge wurden die Wiederherstellungscodes für Ihr Konto bei {{app_name}} deaktiviert. Auch gültige Wiederherstellungscodes werden nicht mehr akzeptiert.

**Falls Sie damit nicht gerechnet haben, kennt möglicherweise jemand Ihr Passwort.** Ändern Sie Ihr Passwort in Ihren Kontoeinstellungen. Falls Sie Hilfe benötigen, wenden Sie sich an Ihre Administration.

Um wieder Wiederherstellungscodes zu verwenden, erstellen Sie in Ihren Kontoeinstellungen einen neuen Satz.

Mit freundlichen Grüßen
{{app_name}}`,
		},
		"es": {
			Subject: "Se han bloqueado tus códigos de recuperación",
			Body: `Hola, {{name}}:

Los códigos de recuperación de tu cuenta de {{app_name}} se han bloqueado tras 100 intentos fallidos consecutivos. Ya no se aceptan ni siquiera los códigos de recuperación válidos.

**Si no lo esperabas, puede que otra persona conozca tu contraseña.** Cambia tu contraseña en la configuración de tu cuenta. Si necesitas ayuda, contacta con tu administrador.

Para volver a usar códigos de recuperación, obtén un nuevo conjunto en la configuración de tu cuenta.

Un saludo,
{{app_name}}`,
		},
		"fr": {
			Subject: "Vos codes de récupération ont été bloqués",
			Body: `Bonjour {{name}},

Les codes de récupération de votre compte {{app_name}} ont été bloqués après 100 échecs consécutifs. Même les codes de récupération valides ne sont plus acceptés.

**Si vous ne vous y attendiez pas, une autre personne connaît peut-être votre mot de passe.** Changez votre mot de passe dans les paramètres de votre compte. Si vous avez besoin d’aide, contactez votre administrateur.

Pour utiliser à nouveau des codes de récupération, obtenez un nouveau jeu de codes dans les paramètres de votre compte.

Cordialement,
{{app_name}}`,
		},
		"hi": {
			Subject: "आपके रिकवरी कोड बंद कर दिए गए",
			Body: `नमस्ते {{name}},

लगातार 100 असफल कोशिशों के बाद आपके {{app_name}} खाते के रिकवरी कोड बंद कर दिए गए हैं। अब सही रिकवरी कोड भी स्वीकार नहीं किए जाते।

**अगर आपको इसकी उम्मीद नहीं थी, तो हो सकता है कि किसी और को आपका पासवर्ड पता हो।** खाता सेटिंग में अपना पासवर्ड बदलें। अगर आपको मदद चाहिए, तो अपने एडमिन से संपर्क करें।

रिकवरी कोड फिर से इस्तेमाल करने के लिए खाता सेटिंग में नया सेट लें।

धन्यवाद,
{{app_name}}`,
		},
		"id": {
			Subject: "Kode pemulihan Anda dinonaktifkan",
			Body: `Halo {{name}},

Kode pemulihan akun {{app_name}} Anda dinonaktifkan setelah 100 percobaan gagal berturut-turut. Kode pemulihan yang benar pun tidak lagi diterima.

**Jika Anda tidak mengharapkannya, orang lain mungkin mengetahui kata sandi Anda.** Ubah kata sandi Anda di pengaturan akun. Jika perlu bantuan, hubungi administrator Anda.

Untuk menggunakan kode pemulihan lagi, dapatkan satu set kode baru di pengaturan akun.

Salam,
{{app_name}}`,
		},
		"it": {
			Subject: "I tuoi codici di recupero sono stati bloccati",
			Body: `Ciao {{name}},

I codici di recupero del tuo account {{app_name}} sono stati bloccati dopo 100 tentativi consecutivi non riusciti. Anche i codici di recupero validi vengono rifiutati.

**Se non te lo aspettavi, qualcun altro potrebbe conoscere la tua password.** Cambia la password nelle impostazioni del tuo account. Se ti serve aiuto, contatta il tuo amministratore.

Per usare di nuovo i codici di recupero, ottieni un nuovo set nelle impostazioni del tuo account.

Un saluto,
{{app_name}}`,
		},
		"ja": {
			Subject: "リカバリーコードが無効になりました",
			Body: `{{name}} 様

試行が 100 回連続で失敗したため、{{app_name}} のアカウントのリカバリーコードが無効になりました。正しいリカバリーコードも使用できません。

**心当たりがない場合は、第三者があなたのパスワードを知っている可能性があります**。アカウント設定でパスワードを変更してください。お困りの場合は、管理者にお問い合わせください。

リカバリーコードを再び使用するには、アカウント設定で新しいリカバリーコードを取得してください。

{{app_name}}`,
		},
		"ko": {
			Subject: "복구 코드 사용이 중지되었습니다",
			Body: `{{name}} 님, 안녕하세요.

100회 연속으로 시도에 실패하여 {{app_name}} 계정의 복구 코드 사용이 중지되었습니다. 올바른 복구 코드도 더 이상 사용할 수 없습니다.

**알고 계신 내용이 아니라면 다른 사람이 비밀번호를 알고 있을 수 있습니다.** 계정 설정에서 비밀번호를 변경하세요. 도움이 필요하면 관리자에게 문의하세요.

복구 코드를 다시 사용하려면 계정 설정에서 새 복구 코드 세트를 받으세요.

감사합니다.
{{app_name}}`,
		},
		"pl": {
			Subject: "Wyłączono Twoje kody odzyskiwania",
			Body: `Dzień dobry {{name}},

Po 100 nieudanych próbach z rzędu wyłączono kody odzyskiwania do Twojego konta w {{app_name}}. Nawet poprawne kody odzyskiwania nie są już akceptowane.

**Jeśli się tego nie spodziewasz, ktoś inny może znać Twoje hasło.** Zmień hasło w ustawieniach konta. Jeśli potrzebujesz pomocy, skontaktuj się z administratorem.

Aby ponownie korzystać z kodów odzyskiwania, wygeneruj nowy zestaw w ustawieniach konta.

Pozdrawiamy
{{app_name}}`,
		},
		"pt-BR": {
			Subject: "Seus códigos de recuperação foram desativados",
			Body: `Olá {{name}},

Os códigos de recuperação da sua conta {{app_name}} foram desativados após 100 tentativas consecutivas sem sucesso. Mesmo os códigos de recuperação corretos não são mais aceitos.

**Se você não esperava por isso, outra pessoa pode saber a sua senha.** Altere a sua senha nas configurações da sua conta. Se precisar de ajuda, entre em contato com o administrador.

Para voltar a usar códigos de recuperação, gere um novo conjunto nas configurações da sua conta.

Atenciosamente,
{{app_name}}`,
		},
		"ru": {
			Subject: "Коды восстановления отключены",
			Body: `Здравствуйте, {{name}}!

После 100 неудачных попыток подряд коды восстановления для вашего аккаунта в {{app_name}} отключены. Даже верные коды восстановления больше не принимаются.

**Если вы этого не ожидали, возможно, кто-то другой знает ваш пароль.** Смените пароль в настройках аккаунта. Если вам нужна помощь, обратитесь к администратору.

Чтобы снова использовать коды восстановления, создайте новый набор в настройках аккаунта.

С уважением,
{{app_name}}`,
		},
		"sw": {
			Subject: "Misimbo yako ya kurejesha akaunti imezimwa",
			Body: `Habari {{name}},

Baada ya majaribio 100 mfululizo kushindikana, misimbo ya kurejesha akaunti yako ya {{app_name}} imezimwa. Hata misimbo sahihi ya kurejesha akaunti haikubaliki tena.

**Ikiwa hukutarajia hili, huenda mtu mwingine anajua nenosiri lako.** Badilisha nenosiri lako katika mipangilio ya akaunti yako. Ikiwa unahitaji msaada, wasiliana na msimamizi wako.

Ili kutumia tena misimbo ya kurejesha akaunti, pata seti mpya katika mipangilio ya akaunti yako.

Kwa heshima,
{{app_name}}`,
		},
		"zh-Hans": {
			Subject: "恢复代码已停用",
			Body: `{{name}}，您好：

由于连续 100 次尝试失败，您的 {{app_name}} 账户的恢复代码已停用。即使是正确的恢复代码也不再被接受。

**如果您对此并不知情，可能有其他人知道您的密码**。请在账户设置中更改密码。如需帮助，请联系您的管理员。

如需再次使用恢复代码，请在账户设置中获取一组新的恢复代码。

{{app_name}}`,
		},
	},
}
