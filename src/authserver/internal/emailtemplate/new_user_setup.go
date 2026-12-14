package emailtemplate

// NewUserSetup is the email an administrator has sent a user they create with no password: the link
// that sets it, as the brand's button and as the URL to copy, and how long it works.
var NewUserSetup = &Email{
	ID: "new_user_setup",
	Placeholders: []Placeholder{
		{Name: AppName}, {Name: Name}, {Name: Link, Required: true}, {Name: Button}, {Name: Expiry},
	},
	BuiltIn: map[string]Text{
		"en": {
			Subject:     "{{app_name}} - create a password for your new account",
			ButtonLabel: "Create password",
			Body: `Hello {{name}},

You can create your password by clicking the link below:

{{button}}

{{link}}

If you have trouble clicking the link, you can copy and paste it into your web browser.

**The link works for {{expiry}}. If it has expired, contact your administrator, who can set your password or let you request a new link from the sign-in page.**

Best regards,
{{app_name}}`,
		},
		"ar": {
			Subject:     "إنشاء كلمة مرور لحسابك الجديد في {{app_name}}",
			ButtonLabel: "إنشاء كلمة المرور",
			Body: `مرحبًا {{name}}،

يمكنك إنشاء كلمة المرور عبر الرابط أدناه:

{{button}}

{{link}}

إذا تعذر فتح الرابط بالضغط عليه، يمكن نسخه ولصقه في متصفح الويب.

**تنتهي صلاحية الرابط خلال {{expiry}}. إذا انتهت صلاحيته، يرجى التواصل مع المسؤول، الذي يمكنه تعيين كلمة المرور الخاصة بك أو إتاحة طلب رابط جديد لك من صفحة تسجيل الدخول.**

مع أطيب التحيات،
{{app_name}}`,
		},
		"de": {
			Subject:     "{{app_name}} – Passwort für Ihr neues Konto festlegen",
			ButtonLabel: "Passwort festlegen",
			Body: `Guten Tag {{name}},

öffnen Sie diesen Link, um Ihr Passwort festzulegen:

{{button}}

{{link}}

Falls sich der Link nicht öffnen lässt, kopieren Sie ihn und fügen Sie ihn in die Adresszeile Ihres Browsers ein.

**Der Link ist {{expiry}} gültig. Falls er abgelaufen ist, wenden Sie sich an Ihre Administration. Sie kann Ihr Passwort festlegen oder Ihnen ermöglichen, über die Anmeldeseite einen neuen Link anzufordern.**

Mit freundlichen Grüßen
{{app_name}}`,
		},
		"es": {
			Subject:     "{{app_name}} - crea una contraseña para tu nueva cuenta",
			ButtonLabel: "Crear contraseña",
			Body: `Hola, {{name}}:

Para crear tu contraseña, abre este enlace:

{{button}}

{{link}}

Si no puedes abrirlo, copia y pega la dirección en tu navegador.

**El enlace es válido durante {{expiry}}. Si ha caducado, contacta con tu administrador, que puede establecer tu contraseña o permitirte solicitar otro enlace desde la página de inicio de sesión.**

Un saludo,
{{app_name}}`,
		},
		"fr": {
			Subject:     "{{app_name}} - créez un mot de passe pour votre nouveau compte",
			ButtonLabel: "Créer le mot de passe",
			Body: "Bonjour {{name}},\n\n" +
				"Pour créer votre mot de passe, cliquez sur le lien ci-dessous :\n\n" +
				"{{button}}\n\n" +
				"{{link}}\n\n" +
				"Si le lien ne s’ouvre pas, copiez-le et collez-le dans votre navigateur.\n\n" +
				"**Le lien est valable {{expiry}}. S’il a expiré, contactez votre administrateur. Il pourra définir votre mot de passe ou vous permettre de demander un nouveau lien depuis la page de connexion.**\n\n" +
				"Cordialement,\n" +
				"{{app_name}}",
		},
		"hi": {
			Subject:     "{{app_name}} - अपने नए खाते के लिए पासवर्ड बनाएं",
			ButtonLabel: "पासवर्ड बनाएं",
			Body: `नमस्ते {{name}},

अपना पासवर्ड बनाने के लिए नीचे दिए गए लिंक पर क्लिक करें:

{{button}}

{{link}}

अगर लिंक पर क्लिक करने में दिक्कत हो, तो इसे कॉपी करके अपने वेब ब्राउज़र में पेस्ट करें।

**यह लिंक {{expiry}} तक काम करेगा। अगर यह समाप्त हो गया है, तो अपने एडमिन से संपर्क करें, जो आपका पासवर्ड सेट कर सकते हैं या लॉग इन पेज से नया लिंक मांगने की सुविधा दे सकते हैं।**

धन्यवाद,
{{app_name}}`,
		},
		"id": {
			Subject:     "{{app_name}} - buat kata sandi untuk akun baru Anda",
			ButtonLabel: "Buat kata sandi",
			Body: `Halo {{name}},

Anda dapat membuat kata sandi Anda melalui tautan di bawah ini:

{{button}}

{{link}}

Jika tautan tidak dapat dibuka, salin dan tempel tautan tersebut ke browser Anda.

**Tautan ini berlaku selama {{expiry}}. Jika sudah kedaluwarsa, hubungi administrator Anda, yang dapat mengatur kata sandi Anda atau memungkinkan Anda meminta tautan baru dari halaman masuk.**

Salam,
{{app_name}}`,
		},
		"it": {
			Subject:     "{{app_name}} - crea una password per il tuo nuovo account",
			ButtonLabel: "Crea la password",
			Body: `Ciao {{name}},

Per creare la tua password, apri questo link:

{{button}}

{{link}}

Se non riesci ad aprire il link, copialo e incollalo nel browser.

**Il link è valido per {{expiry}}. Se è scaduto, contatta il tuo amministratore: può impostare la password oppure permetterti di richiedere un nuovo link dalla pagina di accesso.**

Un saluto,
{{app_name}}`,
		},
		"ja": {
			Subject:     "【{{app_name}}】新しいアカウントのパスワードを作成してください",
			ButtonLabel: "パスワードを作成",
			Body: `{{name}} 様

以下のリンクから、パスワードを作成できます。

{{button}}

{{link}}

リンクをクリックできない場合は、コピーしてブラウザーのアドレスバーに貼り付けてください。

**このリンクの有効期間は {{expiry}}です。期限が切れている場合は、管理者にお問い合わせください。管理者がパスワードを設定するか、ログインページから新しいリンクを申請できるようにします。**

{{app_name}}`,
		},
		"ko": {
			Subject:     "{{app_name}} - 새 계정의 비밀번호를 만드세요",
			ButtonLabel: "비밀번호 만들기",
			Body: `{{name}} 님, 안녕하세요.

아래 링크를 클릭하여 비밀번호를 만들 수 있습니다.

{{button}}

{{link}}

링크를 클릭할 수 없다면 링크를 복사하여 웹 브라우저의 주소 표시줄에 붙여 넣으세요.

**이 링크는 {{expiry}} 동안 유효합니다. 링크가 만료되었다면 관리자에게 문의하세요. 관리자가 비밀번호를 설정하거나, 로그인 페이지에서 새 링크를 요청할 수 있게 해 드립니다.**

감사합니다.
{{app_name}}`,
		},
		"pl": {
			Subject:     "{{app_name}} – utwórz hasło do nowego konta",
			ButtonLabel: "Utwórz hasło",
			Body: `Dzień dobry {{name}},

Aby utworzyć hasło, kliknij poniższy link:

{{button}}

{{link}}

Jeśli nie możesz kliknąć linku, skopiuj go i wklej w pasku adresu przeglądarki.

**Link jest ważny przez {{expiry}}. Jeśli wygasł, skontaktuj się z administratorem, który może ustawić Ci hasło albo pozwolić Ci poprosić o nowy link na stronie logowania.**

Pozdrawiamy
{{app_name}}`,
		},
		//nolint:misspell // the pt-BR text: "problemas" is Portuguese, not a misspelling of "problems"
		"pt-BR": {
			Subject:     "{{app_name}} - crie uma senha para sua nova conta",
			ButtonLabel: "Criar senha",
			Body: `Olá {{name}},

Você pode criar sua senha clicando no link abaixo:

{{button}}

{{link}}

Se tiver problemas para clicar no link, copie e cole o endereço no seu navegador.

**O link funciona por {{expiry}}. Se ele tiver expirado, fale com o administrador, que pode definir a sua senha ou permitir que você solicite um novo link na página de entrada.**

Atenciosamente,
{{app_name}}`,
		},
		"ru": {
			Subject:     "{{app_name}} — создайте пароль для нового аккаунта",
			ButtonLabel: "Создать пароль",
			Body: `Здравствуйте, {{name}}!

Чтобы создать пароль, перейдите по ссылке ниже:

{{button}}

{{link}}

Если ссылка не открывается, скопируйте ее и вставьте в адресную строку браузера.

**Ссылка действует {{expiry}}. Если срок ее действия истек, обратитесь к администратору: он может задать вам пароль или разрешить запросить новую ссылку на странице входа.**

С уважением,
{{app_name}}`,
		},
		"sw": {
			Subject:     "{{app_name}} - tengeneza nenosiri la akaunti yako mpya",
			ButtonLabel: "Tengeneza nenosiri",
			Body: "Habari {{name}},\n\n" +
				"Unaweza kutengeneza nenosiri lako kwa kubofya kiungo kilicho hapa chini:\n\n" +
				"{{button}}\n\n" +
				"{{link}}\n\n" +
				"Ikiwa unapata shida kubofya kiungo hiki, unaweza kukinakili na kukibandika kwenye kivinjari chako cha wavuti.\n\n" +
				"**Kiungo hiki kinatumika kwa muda wa {{expiry}}. Ikiwa muda wake umekwisha, wasiliana na msimamizi wako ambaye anaweza kukuwekea nenosiri au kukuruhusu kuomba kiungo kipya kutoka kwenye ukurasa wa kuingia.**\n\n" +
				"Kwa heshima,\n{{app_name}}",
		},
		"zh-Hans": {
			Subject:     "【{{app_name}}】为您的新账户创建密码",
			ButtonLabel: "创建密码",
			Body: `{{name}}，您好：

您可以点击下面的链接创建密码：

{{button}}

{{link}}

如果无法点击链接，请将其复制并粘贴到浏览器的地址栏中。

**该链接的有效期为{{expiry}}。如果链接已过期，请联系您的管理员，管理员可以为您设置密码，或让您从登录页面申请新的链接。**

{{app_name}}`,
		},
	},
}
