package emailtemplate

// PasswordResetLink is the email forgot password sends a verified, enabled account: the link that
// resets its password, as the brand's button and as the URL to copy, and how long it lasts.
var PasswordResetLink = &Email{
	ID: "password_reset_link",
	Placeholders: []Placeholder{
		{Name: AppName}, {Name: Name}, {Name: Link, Required: true}, {Name: Button}, {Name: Expiry},
	},
	BuiltIn: map[string]Text{
		"en": {
			Subject:     "Password reset",
			ButtonLabel: "Reset password",
			Body: `Hello {{name}},

You can reset your password by clicking the link below:

{{button}}

{{link}}

The link expires in {{expiry}}.

If you have trouble clicking the link, you can copy and paste it into your web browser.

**If you didn't request a password reset, ignore this message.**

Best regards,
{{app_name}}`,
		},
		"ar": {
			Subject:     "إعادة تعيين كلمة المرور",
			ButtonLabel: "إعادة تعيين كلمة المرور",
			Body: `مرحبًا {{name}}،

يمكنك إعادة تعيين كلمة المرور عبر الرابط أدناه:

{{button}}

{{link}}

تنتهي صلاحية الرابط خلال {{expiry}}.

إذا تعذر فتح الرابط بالضغط عليه، يمكن نسخه ولصقه في متصفح الويب.

**إذا لم يتم طلب إعادة تعيين كلمة المرور، يرجى تجاهل هذه الرسالة.**

مع أطيب التحيات،
{{app_name}}`,
		},
		"de": {
			Subject:     "Passwort zurücksetzen",
			ButtonLabel: "Passwort zurücksetzen",
			Body: `Guten Tag {{name}},

öffnen Sie diesen Link, um Ihr Passwort zurückzusetzen:

{{button}}

{{link}}

Der Link läuft nach {{expiry}} ab.

Falls sich der Link nicht öffnen lässt, kopieren Sie ihn und fügen Sie ihn in die Adresszeile Ihres Browsers ein.

**Falls Sie das Zurücksetzen nicht angefordert haben, können Sie diese E-Mail ignorieren.**

Mit freundlichen Grüßen
{{app_name}}`,
		},
		"es": {
			Subject:     "Restablecimiento de contraseña",
			ButtonLabel: "Restablecer contraseña",
			Body: `Hola, {{name}}:

Para restablecer tu contraseña, abre este enlace:

{{button}}

{{link}}

El enlace caduca en {{expiry}}.

Si no puedes abrirlo, copia y pega la dirección en tu navegador.

**Si no has solicitado restablecer tu contraseña, puedes ignorar este correo.**

Un saludo,
{{app_name}}`,
		},
		"fr": {
			Subject:     "Réinitialisation du mot de passe",
			ButtonLabel: "Réinitialiser le mot de passe",
			Body: "Bonjour {{name}},\n\n" +
				"Pour réinitialiser votre mot de passe, cliquez sur le lien ci-dessous :\n\n" +
				"{{button}}\n\n" +
				"{{link}}\n\n" +
				"Le lien expire dans {{expiry}}.\n\n" +
				"Si le lien ne s’ouvre pas, copiez-le et collez-le dans votre navigateur.\n\n" +
				"**Si vous n’avez pas demandé à réinitialiser votre mot de passe, ignorez cet e-mail.**\n\n" +
				"Cordialement,\n" +
				"{{app_name}}",
		},
		"hi": {
			Subject:     "पासवर्ड रीसेट",
			ButtonLabel: "पासवर्ड रीसेट करें",
			Body: `नमस्ते {{name}},

अपना पासवर्ड रीसेट करने के लिए नीचे दिए गए लिंक पर क्लिक करें:

{{button}}

{{link}}

यह लिंक {{expiry}} में समाप्त हो जाएगा।

अगर लिंक पर क्लिक करने में दिक्कत हो, तो इसे कॉपी करके अपने वेब ब्राउज़र में पेस्ट करें।

**अगर आपने पासवर्ड रीसेट का अनुरोध नहीं किया है, तो कृपया इस ईमेल को अनदेखा करें।**

धन्यवाद,
{{app_name}}`,
		},
		"id": {
			Subject:     "Atur ulang kata sandi",
			ButtonLabel: "Atur ulang kata sandi",
			Body: `Halo {{name}},

Anda dapat mengatur ulang kata sandi Anda melalui tautan di bawah ini:

{{button}}

{{link}}

Tautan ini kedaluwarsa dalam {{expiry}}.

Jika tautan tidak dapat dibuka, salin dan tempel tautan tersebut ke browser Anda.

**Jika Anda tidak meminta pengaturan ulang kata sandi, abaikan email ini.**

Salam,
{{app_name}}`,
		},
		"it": {
			Subject:     "Reimpostazione della password",
			ButtonLabel: "Reimposta la password",
			Body: `Ciao {{name}},

Per reimpostare la password, apri questo link:

{{button}}

{{link}}

Il link scade tra {{expiry}}.

Se non riesci ad aprire il link, copialo e incollalo nel browser.

**Se non hai richiesto di reimpostare la password, ignora questa email.**

Un saluto,
{{app_name}}`,
		},
		"ja": {
			Subject:     "パスワードのリセット",
			ButtonLabel: "パスワードをリセット",
			Body: `{{name}} 様

以下のリンクから、パスワードをリセットできます。

{{button}}

{{link}}

このリンクの有効期限は {{expiry}}です。

リンクをクリックできない場合は、コピーしてブラウザーのアドレスバーに貼り付けてください。

**パスワードのリセットを依頼していない場合は、このメールを無視してください。**

{{app_name}}`,
		},
		"ko": {
			Subject:     "비밀번호 재설정",
			ButtonLabel: "비밀번호 재설정",
			Body: `{{name}} 님, 안녕하세요.

아래 링크를 클릭하여 비밀번호를 재설정할 수 있습니다.

{{button}}

{{link}}

이 링크는 {{expiry}} 후에 만료됩니다.

링크를 클릭할 수 없다면 링크를 복사하여 웹 브라우저의 주소 표시줄에 붙여 넣으세요.

**비밀번호 재설정을 요청하지 않으셨다면 이 이메일을 무시하세요.**

감사합니다.
{{app_name}}`,
		},
		"pl": {
			Subject:     "Resetowanie hasła",
			ButtonLabel: "Zresetuj hasło",
			Body: `Dzień dobry {{name}},

Aby zresetować hasło, kliknij poniższy link:

{{button}}

{{link}}

Link wygaśnie za {{expiry}}.

Jeśli nie możesz kliknąć linku, skopiuj go i wklej w pasku adresu przeglądarki.

**Jeśli prośba o zresetowanie hasła nie pochodziła od Ciebie, zignoruj tę wiadomość.**

Pozdrawiamy
{{app_name}}`,
		},
		//nolint:misspell // the pt-BR text: "problemas" is Portuguese, not a misspelling of "problems"
		"pt-BR": {
			Subject:     "Redefinição de senha",
			ButtonLabel: "Redefinir senha",
			Body: `Olá {{name}},

Você pode redefinir sua senha clicando no link abaixo:

{{button}}

{{link}}

O link expira em {{expiry}}.

Se tiver problemas para clicar no link, copie e cole o endereço no seu navegador.

**Caso você não tenha solicitado a redefinição da senha, desconsidere este e-mail.**

Atenciosamente,
{{app_name}}`,
		},
		"ru": {
			Subject:     "Сброс пароля",
			ButtonLabel: "Сбросить пароль",
			Body: `Здравствуйте, {{name}}!

Чтобы сбросить пароль, перейдите по ссылке ниже:

{{button}}

{{link}}

Срок действия ссылки истечет через {{expiry}}.

Если ссылка не открывается, скопируйте ее и вставьте в адресную строку браузера.

**Если вы не запрашивали сброс пароля, просто проигнорируйте это письмо.**

С уважением,
{{app_name}}`,
		},
		"sw": {
			Subject:     "Weka upya nenosiri",
			ButtonLabel: "Weka upya nenosiri",
			Body: "Habari {{name}},\n\n" +
				"Unaweza kuweka upya nenosiri lako kwa kubofya kiungo kilicho hapa chini:\n\n" +
				"{{button}}\n\n" +
				"{{link}}\n\n" +
				"Kiungo hiki kitakoma kufanya kazi baada ya muda wa {{expiry}}.\n\n" +
				"Ikiwa unapata shida kubofya kiungo hiki, unaweza kukinakili na kukibandika kwenye kivinjari chako cha wavuti.\n\n" +
				"**Ikiwa hukuomba kuweka upya nenosiri, puuza ujumbe huu.**\n\n" +
				"Kwa heshima,\n{{app_name}}",
		},
		"zh-Hans": {
			Subject:     "重置密码",
			ButtonLabel: "重置密码",
			Body: `{{name}}，您好：

您可以点击下面的链接重置密码：

{{button}}

{{link}}

该链接将在{{expiry}}后过期。

如果无法点击链接，请将其复制并粘贴到浏览器的地址栏中。

**如果您没有申请重置密码，请忽略此邮件。**

{{app_name}}`,
		},
	},
}
