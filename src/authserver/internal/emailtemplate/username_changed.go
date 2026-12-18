package emailtemplate

// UsernameChanged never discloses the old or new sign-in name.
var UsernameChanged = &Email{
	ID:           "username_changed",
	Placeholders: []Placeholder{{Name: AppName}, {Name: Name}},
	BuiltIn: map[string]Text{
		"en": {Subject: "Your sign-in username changed", Body: `Hello {{name}},

If you did not change the username for your {{app_name}} account, contact your administrator immediately.

Best regards,
{{app_name}}`},
		"de": {Subject: "Ihr Anmeldename wurde geändert", Body: `Guten Tag {{name}},

Wenn Sie den Anmeldenamen für Ihr Konto bei {{app_name}} nicht geändert haben, wenden Sie sich sofort an Ihre Administration.

Mit freundlichen Grüßen
{{app_name}}`},
		"fr": {Subject: "Votre nom d’utilisateur a changé", Body: `Bonjour {{name}},

Si vous n’avez pas modifié le nom d’utilisateur de votre compte {{app_name}}, contactez immédiatement votre administrateur.

Cordialement,
{{app_name}}`},
		"es": {Subject: "Tu nombre de usuario ha cambiado", Body: `Hola, {{name}}:

Si no has cambiado el nombre de usuario de tu cuenta de {{app_name}}, contacta de inmediato con tu administrador.

Un saludo,
{{app_name}}`},
		"pt-BR": {Subject: "Seu nome de usuário mudou", Body: `Olá {{name}},

Se você não alterou o nome de usuário da sua conta em {{app_name}}, entre em contato com o administrador imediatamente.

Atenciosamente,
{{app_name}}`},
		"it": {Subject: "Il tuo nome utente è cambiato", Body: `Ciao {{name}},

Se non hai cambiato il nome utente del tuo account {{app_name}}, contatta subito l'amministratore.

Un saluto,
{{app_name}}`},
		"ru": {Subject: "Ваше имя пользователя изменено", Body: `Здравствуйте, {{name}}!

Если вы не меняли имя пользователя своей учетной записи {{app_name}}, немедленно свяжитесь с администратором.

С уважением,
{{app_name}}`},
		"pl": {Subject: "Nazwa użytkownika została zmieniona", Body: `Dzień dobry {{name}},

Jeśli zmiana nazwy użytkownika konta {{app_name}} nie została dokonana przez Ciebie, natychmiast skontaktuj się z administratorem.

Pozdrawiamy
{{app_name}}`},
		"ar": {Subject: "تغير اسم المستخدم الخاص بك", Body: `مرحبًا {{name}}،

إذا لم تغير اسم المستخدم لحسابك في {{app_name}}، فتواصل مع المسؤول فورا.

مع أطيب التحيات،
{{app_name}}`},
		"hi": {Subject: "आपका उपयोगकर्ता नाम बदल गया है", Body: `नमस्ते {{name}},

अगर आपने अपने {{app_name}} खाते का उपयोगकर्ता नाम नहीं बदला है, तो तुरंत अपने एडमिन से संपर्क करें।

धन्यवाद,
{{app_name}}`},
		"id": {Subject: "Nama pengguna Anda telah berubah", Body: `Halo {{name}},

Jika Anda tidak mengubah nama pengguna akun {{app_name}} Anda, segera hubungi administrator.

Salam,
{{app_name}}`},
		"ja": {Subject: "ユーザー名が変更されました", Body: `{{name}} 様

{{app_name}} アカウントのユーザー名の変更に心当たりがない場合は、すぐに管理者に連絡してください。

{{app_name}}`},
		"ko": {Subject: "사용자 이름이 변경되었습니다", Body: `{{name}} 님, 안녕하세요.

{{app_name}} 계정의 사용자 이름을 직접 변경하지 않았다면 즉시 관리자에게 문의하세요.

감사합니다.
{{app_name}}`},
		"sw": {Subject: "Jina lako la mtumiaji limebadilishwa", Body: `Habari {{name}},

Ikiwa hukubadilisha jina la mtumiaji la akaunti yako ya {{app_name}}, wasiliana na msimamizi wako mara moja.

Kwa heshima,
{{app_name}}`},
		"zh-Hans": {Subject: "您的用户名已更改", Body: `{{name}}，您好：

如果您没有更改 {{app_name}} 账号的用户名，请立即联系管理员。

{{app_name}}`},
	}}
