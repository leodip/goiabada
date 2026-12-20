package emailtemplate

// VerificationCode is the email that sends an account the code that verifies its address, boxed,
// and how long it lasts (#1277: code-only, no link).
var VerificationCode = &Email{
	ID: "verification_code",
	Placeholders: []Placeholder{
		{Name: AppName}, {Name: Name}, {Name: Code, Required: true}, {Name: Expiry},
	},
	BuiltIn: map[string]Text{
		"en": {
			Subject: "Email verification - code {{code}}",
			Body: `Hello {{name}},

This is your email verification code:

{{code}}

The code expires in {{expiry}}.

Best regards,
{{app_name}}`,
		},
		"ar": {
			Subject: "التحقق من البريد الإلكتروني - الرمز {{code}}",
			Body: `مرحبًا {{name}}،

هذا هو رمز التحقق من بريدك الإلكتروني:

{{code}}

تنتهي صلاحية الرمز خلال {{expiry}}.

مع أطيب التحيات،
{{app_name}}`,
		},
		"de": {
			Subject: "E-Mail-Bestätigung – Code {{code}}",
			Body: `Guten Tag {{name}},

mit diesem Code können Sie Ihre E-Mail-Adresse bestätigen:

{{code}}

Der Code läuft nach {{expiry}} ab.

Mit freundlichen Grüßen
{{app_name}}`,
		},
		"es": {
			Subject: "Verificación del correo - código {{code}}",
			Body: `Hola, {{name}}:

Este es tu código de verificación del correo electrónico:

{{code}}

El código caduca en {{expiry}}.

Un saludo,
{{app_name}}`,
		},
		"fr": {
			Subject: "Vérification de l’adresse e-mail - code {{code}}",
			Body: "Bonjour {{name}},\n\n" +
				"Voici votre code de vérification de l’adresse e-mail :\n\n" +
				"{{code}}\n\n" +
				"Le code expire dans {{expiry}}.\n\n" +
				"Cordialement,\n" +
				"{{app_name}}",
		},
		"hi": {
			Subject: "ईमेल पते की पुष्टि - कोड {{code}}",
			Body: `नमस्ते {{name}},

यह आपके ईमेल पते का पुष्टि कोड है:

{{code}}

यह कोड {{expiry}} में समाप्त हो जाएगा।

धन्यवाद,
{{app_name}}`,
		},
		"id": {
			Subject: "Verifikasi email - kode {{code}}",
			Body: `Halo {{name}},

Ini kode verifikasi email Anda:

{{code}}

Kode ini kedaluwarsa dalam {{expiry}}.

Salam,
{{app_name}}`,
		},
		"it": {
			Subject: "Verifica email - codice {{code}}",
			Body: `Ciao {{name}},

Ecco il tuo codice di verifica dell'indirizzo email:

{{code}}

Il codice scade tra {{expiry}}.

Un saluto,
{{app_name}}`,
		},
		"ja": {
			Subject: "メールアドレスの確認コード：{{code}}",
			Body: `{{name}} 様

メールアドレスの確認コードは次のとおりです。

{{code}}

このコードの有効期限は {{expiry}}です。

{{app_name}}`,
		},
		"ko": {
			Subject: "이메일 주소 확인 - 코드 {{code}}",
			Body: `{{name}} 님, 안녕하세요.

이메일 주소 확인 코드는 다음과 같습니다.

{{code}}

이 코드는 {{expiry}} 후에 만료됩니다.

감사합니다.
{{app_name}}`,
		},
		"pl": {
			Subject: "Weryfikacja adresu e-mail – kod {{code}}",
			Body: `Dzień dobry {{name}},

Oto Twój kod weryfikacyjny adresu e-mail:

{{code}}

Kod wygaśnie za {{expiry}}.

Pozdrawiamy
{{app_name}}`,
		},
		"pt-BR": {
			Subject: "Verificação de e-mail - código {{code}}",
			Body: `Olá {{name}},

Este é o seu código de verificação de e-mail:

{{code}}

O código expira em {{expiry}}.

Atenciosamente,
{{app_name}}`,
		},
		"ru": {
			Subject: "Подтверждение адреса электронной почты — код {{code}}",
			Body: `Здравствуйте, {{name}}!

Ваш код подтверждения адреса электронной почты:

{{code}}

Срок действия кода истечет через {{expiry}}.

С уважением,
{{app_name}}`,
		},
		"sw": {
			Subject: "Uthibitishaji wa barua pepe - msimbo {{code}}",
			Body: "Habari {{name}},\n\n" +
				"Huu ni msimbo wako wa uthibitishaji wa barua pepe:\n\n" +
				"{{code}}\n\n" +
				"Muda wa kutumia msimbo huu utaisha ndani ya {{expiry}}.\n\n" +
				"Kwa heshima,\n{{app_name}}",
		},
		"zh-Hans": {
			Subject: "电子邮件地址验证码：{{code}}",
			Body: `{{name}}，您好：

您的电子邮件地址验证码是：

{{code}}

该验证码将在{{expiry}}后过期。

{{app_name}}`,
		},
	},
}
