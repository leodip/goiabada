package emailtemplate

// ActivationLink is the email registration with verification sends an address that has no account:
// the link that creates the account once its holder chooses a password, as the brand's button and as
// the URL to copy, and how long it lasts.
var ActivationLink = &Email{
	ID: "activation_link",
	Placeholders: []Placeholder{
		{Name: AppName}, {Name: Link, Required: true}, {Name: Button}, {Name: Expiry},
	},
	BuiltIn: map[string]Text{
		"en": {
			Subject:     "Activate your account",
			ButtonLabel: "Activate account",
			Body: `Hello,

To finish creating your {{app_name}} account, click the link below and choose a password:

{{button}}

{{link}}

The link expires in {{expiry}}. If you have trouble clicking it, copy and paste it into your web browser.

If you didn't ask to create an account, ignore this message: no account is created unless the link is used.

Best regards,
{{app_name}}`,
		},
		"ar": {
			Subject:     "تفعيل حسابك",
			ButtonLabel: "تفعيل الحساب",
			Body: `مرحبًا،

لإكمال إنشاء حسابك في {{app_name}}، يرجى الضغط على الرابط أدناه واختيار كلمة المرور:

{{button}}

{{link}}

تنتهي صلاحية الرابط خلال {{expiry}}. إذا تعذر فتحه بالضغط عليه، يمكن نسخه ولصقه في متصفح الويب.

إذا لم يكن طلب إنشاء الحساب منك، يرجى تجاهل هذه الرسالة: لا يتم إنشاء أي حساب ما لم يتم استخدام الرابط.

مع أطيب التحيات،
{{app_name}}`,
		},
		"de": {
			Subject:     "Aktivieren Sie Ihr Konto",
			ButtonLabel: "Konto aktivieren",
			Body: `Guten Tag,

öffnen Sie diesen Link und wählen Sie ein Passwort, um Ihr Konto bei {{app_name}} fertig einzurichten:

{{button}}

{{link}}

Der Link läuft nach {{expiry}} ab. Falls er sich nicht öffnen lässt, kopieren Sie ihn und fügen Sie ihn in die Adresszeile Ihres Browsers ein.

Falls Sie kein Konto erstellen wollten, ignorieren Sie diese Nachricht. Es wird kein Konto erstellt, solange der Link nicht verwendet wird.

Mit freundlichen Grüßen
{{app_name}}`,
		},
		"es": {
			Subject:     "Activa tu cuenta",
			ButtonLabel: "Activar cuenta",
			Body: `Hola:

Para terminar de crear tu cuenta de {{app_name}}, abre este enlace y elige una contraseña:

{{button}}

{{link}}

El enlace caduca en {{expiry}}. Si no puedes abrirlo, copia y pega la dirección en tu navegador.

Si no has solicitado crear una cuenta, puedes ignorar este mensaje: la cuenta no se creará si no se usa el enlace.

Un saludo,
{{app_name}}`,
		},
		"fr": {
			Subject:     "Activez votre compte",
			ButtonLabel: "Activer le compte",
			Body: "Bonjour,\n\n" +
				"Pour terminer la création de votre compte {{app_name}}, cliquez sur le lien ci-dessous et choisissez un mot de passe :\n\n" +
				"{{button}}\n\n" +
				"{{link}}\n\n" +
				"Le lien expire dans {{expiry}}. S’il ne s’ouvre pas, copiez-le et collez-le dans votre navigateur.\n\n" +
				"Si vous n’avez pas demandé à créer un compte, ignorez ce message : aucun compte ne sera créé tant que le lien ne sera pas utilisé.\n\n" +
				"Cordialement,\n" +
				"{{app_name}}",
		},
		"hi": {
			Subject:     "अपना खाता सक्रिय करें",
			ButtonLabel: "खाता सक्रिय करें",
			Body: `नमस्ते,

अपना {{app_name}} खाता बनाना पूरा करने के लिए, नीचे दिए गए लिंक पर क्लिक करें और एक पासवर्ड चुनें:

{{button}}

{{link}}

यह लिंक {{expiry}} में समाप्त हो जाएगा। अगर लिंक पर क्लिक करने में दिक्कत हो, तो इसे कॉपी करके अपने वेब ब्राउज़र में पेस्ट करें।

अगर आपने खाता बनाने के लिए नहीं कहा था, तो इस ईमेल को अनदेखा करें: लिंक का उपयोग हुए बिना कोई खाता नहीं बनता।

धन्यवाद,
{{app_name}}`,
		},
		"id": {
			Subject:     "Aktifkan akun Anda",
			ButtonLabel: "Aktifkan akun",
			Body: `Halo,

Untuk menyelesaikan pembuatan akun {{app_name}} Anda, buka tautan di bawah ini dan pilih kata sandi:

{{button}}

{{link}}

Tautan ini kedaluwarsa dalam {{expiry}}. Jika tautan tidak dapat dibuka, salin dan tempel tautan tersebut ke browser Anda.

Jika Anda tidak meminta pembuatan akun, abaikan pesan ini: akun tidak akan dibuat kecuali tautan tersebut digunakan.

Salam,
{{app_name}}`,
		},
		"it": {
			Subject:     "Attiva il tuo account",
			ButtonLabel: "Attiva l'account",
			Body: `Ciao,

Per completare la creazione del tuo account {{app_name}}, apri questo link e scegli una password:

{{button}}

{{link}}

Il link scade tra {{expiry}}. Se non riesci ad aprirlo, copialo e incollalo nel browser.

Se non hai chiesto di creare un account, ignora questo messaggio: non viene creato alcun account finché il link non viene usato.

Un saluto,
{{app_name}}`,
		},
		"ja": {
			Subject:     "アカウントの有効化",
			ButtonLabel: "アカウントを有効化",
			Body: `{{app_name}} のアカウント作成を完了するには、以下のリンクをクリックしてパスワードを設定してください。

{{button}}

{{link}}

このリンクの有効期限は {{expiry}}です。リンクをクリックできない場合は、コピーしてブラウザーのアドレスバーに貼り付けてください。

アカウントの作成を依頼していない場合は、このメールを無視してください。リンクが使用されない限り、アカウントは作成されません。

{{app_name}}`,
		},
		"ko": {
			Subject:     "계정을 활성화하세요",
			ButtonLabel: "계정 활성화",
			Body: `안녕하세요.

{{app_name}} 계정 만들기를 완료하려면 아래 링크를 클릭하고 비밀번호를 설정하세요.

{{button}}

{{link}}

이 링크는 {{expiry}} 후에 만료됩니다. 링크를 클릭할 수 없다면 링크를 복사하여 웹 브라우저의 주소 표시줄에 붙여 넣으세요.

계정을 만들려고 하지 않으셨다면 이 이메일을 무시하세요. 링크를 사용하지 않으면 계정은 만들어지지 않습니다.

감사합니다.
{{app_name}}`,
		},
		"pl": {
			Subject:     "Aktywuj konto",
			ButtonLabel: "Aktywuj konto",
			Body: `Dzień dobry,

Aby dokończyć zakładanie konta w {{app_name}}, kliknij poniższy link i wybierz hasło:

{{button}}

{{link}}

Link wygaśnie za {{expiry}}. Jeśli nie możesz go kliknąć, skopiuj go i wklej w pasku adresu przeglądarki.

Jeśli prośba o założenie konta nie pochodziła od Ciebie, zignoruj tę wiadomość: konto powstanie tylko wtedy, gdy ktoś użyje linku.

Pozdrawiamy
{{app_name}}`,
		},
		//nolint:misspell // the pt-BR text: "problemas" is Portuguese, not a misspelling of "problems"
		"pt-BR": {
			Subject:     "Ative sua conta",
			ButtonLabel: "Ativar conta",
			Body: `Olá,

Para terminar de criar sua conta no {{app_name}}, clique no link abaixo e escolha uma senha:

{{button}}

{{link}}

O link expira em {{expiry}}. Se tiver problemas para clicar nele, copie e cole o endereço no seu navegador.

Se você não pediu para criar uma conta, ignore esta mensagem: nenhuma conta é criada a menos que o link seja usado.

Atenciosamente,
{{app_name}}`,
		},
		"ru": {
			Subject:     "Активируйте аккаунт",
			ButtonLabel: "Активировать аккаунт",
			Body: `Здравствуйте!

Чтобы завершить создание аккаунта в {{app_name}}, перейдите по ссылке ниже и задайте пароль:

{{button}}

{{link}}

Срок действия ссылки истечет через {{expiry}}. Если ссылка не открывается, скопируйте ее и вставьте в адресную строку браузера.

Если вы не создавали аккаунт, проигнорируйте это письмо: аккаунт не будет создан, пока ссылка не использована.

С уважением,
{{app_name}}`,
		},
		"sw": {
			Subject:     "Wezesha akaunti yako",
			ButtonLabel: "Wezesha akaunti",
			Body: "Habari,\n\n" +
				"Ili kukamilisha kufungua akaunti yako ya {{app_name}}, bofya kiungo kilicho hapa chini na uchague nenosiri:\n\n" +
				"{{button}}\n\n" +
				"{{link}}\n\n" +
				"Kiungo hiki kitakoma kufanya kazi baada ya muda wa {{expiry}}. Ikiwa unapata shida kukibofya, kinakili na ukibandike kwenye kivinjari chako cha wavuti.\n\n" +
				"Ikiwa hukuomba kufungua akaunti, puuza ujumbe huu: hakuna akaunti inayofunguliwa isipokuwa kiungo hiki kitumike.\n\n" +
				"Kwa heshima,\n{{app_name}}",
		},
		"zh-Hans": {
			Subject:     "激活您的账户",
			ButtonLabel: "激活账户",
			Body: `您好：

要完成 {{app_name}} 账户的创建，请点击下面的链接并设置密码：

{{button}}

{{link}}

该链接将在{{expiry}}后过期。如果无法点击链接，请将其复制并粘贴到浏览器的地址栏中。

如果您没有申请创建账户，请忽略此邮件：除非使用该链接，否则不会创建账户。

{{app_name}}`,
		},
	},
}
