package emailtemplate

// RegistrationExistingAccount is the notice registration with verification sends a verified, enabled
// account whose address someone tried to register: nothing was created, and the link resets the
// password.
var RegistrationExistingAccount = &Email{
	ID: "registration_existing_account",
	Placeholders: []Placeholder{
		{Name: AppName}, {Name: Link},
	},
	BuiltIn: map[string]Text{
		"en": {
			Subject: "You already have an account",
			Body: `Hello,

Someone, possibly you, tried to create a new {{app_name}} account with this email address. This address already has an account, so no new account was created.

If it was you, sign in with your existing account. If you don't remember your password, you can reset it here: {{link}}

If it wasn't you, you can ignore this message. Your account has not been changed.

Best regards,
{{app_name}}`,
		},
		"ar": {
			Subject: "لديك حساب بالفعل",
			Body: `مرحبًا،

جرت محاولة لإنشاء حساب جديد في {{app_name}} بعنوان البريد الإلكتروني هذا، وربما كانت المحاولة منك. لهذا العنوان حساب بالفعل، لذا لم يتم إنشاء حساب جديد.

إذا كان ذلك منك، يرجى تسجيل الدخول بحسابك الحالي. وإذا نسيت كلمة المرور، يمكنك إعادة تعيينها هنا: {{link}}

إذا لم يكن ذلك منك، يمكن تجاهل هذه الرسالة. لم يتم تغيير حسابك.

مع أطيب التحيات،
{{app_name}}`,
		},
		"de": {
			Subject: "Sie haben bereits ein Konto",
			Body: `Guten Tag,

jemand hat versucht, mit dieser E-Mail-Adresse ein neues Konto bei {{app_name}} zu erstellen. Möglicherweise waren Sie das selbst. Für diese Adresse gibt es bereits ein Konto. Daher wurde kein neues Konto erstellt.

Falls Sie die Anfrage gestellt haben, melden Sie sich mit Ihrem bestehenden Konto an. Wenn Sie Ihr Passwort vergessen haben, können Sie es hier zurücksetzen: {{link}}

Andernfalls können Sie diese Nachricht ignorieren. Ihr Konto wurde nicht geändert.

Mit freundlichen Grüßen
{{app_name}}`,
		},
		"es": {
			Subject: "Ya tienes una cuenta",
			Body: `Hola:

Alguien, quizá tú, ha intentado crear una cuenta de {{app_name}} con esta dirección de correo electrónico. La dirección ya tiene una cuenta, por lo que no se ha creado otra.

Si has sido tú, inicia sesión con tu cuenta existente. Si no recuerdas tu contraseña, puedes restablecerla aquí: {{link}}

Si no has sido tú, puedes ignorar este mensaje. Tu cuenta no ha cambiado.

Un saludo,
{{app_name}}`,
		},
		//nolint:misspell // the fr text: "existant" is French, not a misspelling of "existent"
		"fr": {
			Subject: "Vous avez déjà un compte",
			Body: "Bonjour,\n\n" +
				"Une personne, peut-être vous, a essayé de créer un compte {{app_name}} avec cette adresse e-mail. Cette adresse correspond déjà à un compte. Aucun nouveau compte n’a donc été créé.\n\n" +
				"Si c’était vous, connectez-vous à votre compte existant. Si vous avez oublié votre mot de passe, vous pouvez le réinitialiser ici : {{link}}\n\n" +
				"Sinon, vous pouvez ignorer ce message. Votre compte n’a pas été modifié.\n\n" +
				"Cordialement,\n" +
				"{{app_name}}",
		},
		"hi": {
			Subject: "आपका खाता पहले से मौजूद है",
			Body: `नमस्ते,

किसी ने, शायद आपने, इस ईमेल पते से एक नया {{app_name}} खाता बनाने की कोशिश की। इस पते का खाता पहले से मौजूद है, इसलिए कोई नया खाता नहीं बनाया गया।

अगर यह आपने किया था, तो अपने मौजूदा खाते से लॉग इन करें। अगर पासवर्ड याद नहीं है, तो उसे यहां रीसेट किया जा सकता है: {{link}}

अगर यह आपने नहीं किया था, तो इस ईमेल को अनदेखा किया जा सकता है। आपके खाते में कोई बदलाव नहीं किया गया है।

धन्यवाद,
{{app_name}}`,
		},
		"id": {
			Subject: "Anda sudah memiliki akun",
			Body: `Halo,

Seseorang, mungkin Anda sendiri, mencoba membuat akun {{app_name}} baru dengan alamat email ini. Alamat ini sudah memiliki akun, jadi tidak ada akun baru yang dibuat.

Jika itu Anda, masuklah dengan akun Anda yang sudah ada. Jika Anda lupa kata sandi, Anda dapat mengatur ulangnya di sini: {{link}}

Jika itu bukan Anda, abaikan pesan ini. Akun Anda tidak diubah.

Salam,
{{app_name}}`,
		},
		//nolint:misspell // the it text: "modificato" is Italian, not a misspelling of "modification"
		"it": {
			Subject: "Hai già un account",
			Body: `Ciao,

Qualcuno, forse tu, ha provato a creare un nuovo account {{app_name}} con questo indirizzo email. L'indirizzo ha già un account, quindi non ne è stato creato uno nuovo.

Se hai fatto tu la richiesta, accedi con il tuo account esistente. Se non ricordi la password, puoi reimpostarla qui: {{link}}

Altrimenti, puoi ignorare questo messaggio. Il tuo account non è stato modificato.

Un saluto,
{{app_name}}`,
		},
		"ja": {
			Subject: "アカウントはすでに存在します",
			Body: `どなたか（ご本人かもしれません）が、このメールアドレスで {{app_name}} の新しいアカウントを作成しようとしました。このアドレスにはすでにアカウントがあるため、新しいアカウントは作成されていません。

ご本人の場合は、既存のアカウントでログインしてください。パスワードを忘れた場合は、こちらからリセットできます：{{link}}

ご本人でない場合は、このメールを無視してください。アカウントは変更されていません。

{{app_name}}`,
		},
		"ko": {
			Subject: "이미 계정이 있습니다",
			Body: `안녕하세요.

본인 또는 다른 누군가가 이 이메일 주소로 새 {{app_name}} 계정을 만들려고 했습니다. 이 주소에는 이미 계정이 있으므로 새 계정은 만들어지지 않았습니다.

본인이라면 기존 계정으로 로그인하세요. 비밀번호가 기억나지 않으면 여기에서 재설정할 수 있습니다: {{link}}

본인이 아니라면 이 이메일을 무시하셔도 됩니다. 계정은 변경되지 않았습니다.

감사합니다.
{{app_name}}`,
		},
		//nolint:misspell // the pl text: "nowe" is Polish, not a misspelling of "now"
		"pl": {
			Subject: "Masz już konto",
			Body: `Dzień dobry,

Próbowano założyć nowe konto w {{app_name}} z użyciem tego adresu e-mail, być może z Twojej inicjatywy. Ten adres ma już konto, więc nie utworzono nowego.

Jeśli to Ty, zaloguj się na istniejące konto. Jeśli nie pamiętasz hasła, możesz je zresetować tutaj: {{link}}

Jeśli to nie Ty, możesz zignorować tę wiadomość. Twoje konto nie zostało zmienione.

Pozdrawiamy
{{app_name}}`,
		},
		"pt-BR": {
			Subject: "Você já tem uma conta",
			Body: `Olá,

Alguém, possivelmente você, tentou criar uma nova conta no {{app_name}} com este endereço de e-mail. Este endereço já tem uma conta, então nenhuma conta nova foi criada.

Se foi você, entre com sua conta existente. Se não se lembra da sua senha, pode redefini-la aqui: {{link}}

Se não foi você, pode ignorar esta mensagem. Sua conta não foi alterada.

Atenciosamente,
{{app_name}}`,
		},
		"ru": {
			Subject: "У вас уже есть аккаунт",
			Body: `Здравствуйте!

Кто-то, возможно вы, попытался создать новый аккаунт в {{app_name}} с этим адресом электронной почты. С этим адресом уже связан аккаунт, поэтому новый аккаунт не создан.

Если это были вы, войдите в существующий аккаунт. Если вы не помните пароль, его можно сбросить здесь: {{link}}

Если это были не вы, проигнорируйте это письмо. Ваш аккаунт не изменен.

С уважением,
{{app_name}}`,
		},
		"sw": {
			Subject: "Tayari una akaunti",
			Body: "Habari,\n\n" +
				"Mtu fulani, pengine wewe, alijaribu kufungua akaunti mpya ya {{app_name}} kwa kutumia anwani hii ya barua pepe. Anwani hii tayari ina akaunti, kwa hivyo hakuna akaunti mpya iliyofunguliwa.\n\n" +
				"Ikiwa ni wewe, ingia kwa kutumia akaunti yako iliyopo. Ikiwa hukumbuki nenosiri lako, unaweza kuliweka upya hapa: {{link}}\n\n" +
				"Ikiwa hukuwa wewe, unaweza kupuuza ujumbe huu. Akaunti yako haijabadilishwa.\n\n" +
				"Kwa heshima,\n{{app_name}}",
		},
		"zh-Hans": {
			Subject: "您已有账户",
			Body: `您好：

有人（可能是您本人）尝试使用此电子邮件地址创建新的 {{app_name}} 账户。此地址已有账户，因此未创建新账户。

如果是您本人，请使用现有账户登录。如果您忘记了密码，可以在此重置：{{link}}

如果不是您本人，可以忽略此邮件。您的账户未作任何更改。

{{app_name}}`,
		},
	},
}
