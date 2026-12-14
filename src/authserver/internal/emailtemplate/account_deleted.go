package emailtemplate

// AccountDeleted tells a user they deleted their own account on the Account pages.
var AccountDeleted = &Email{
	ID: "account_deleted",
	Placeholders: []Placeholder{
		{Name: AppName}, {Name: Name},
	},
	BuiltIn: map[string]Text{
		"en": {
			Subject: "Your account was deleted",
			Body: `Hello {{name}},

Your {{app_name}} account was deleted from your account settings. You can no longer sign in with it, and apps can no longer get access to it.

If you made this change, you don't need to do anything.

**If you didn't, someone else knew your password.** Contact your administrator.

Best regards,
{{app_name}}`,
		},
		"ar": {
			Subject: "تم حذف حسابك",
			Body: `مرحبًا {{name}}،

تم حذف حسابك في {{app_name}} من إعدادات حسابك. لم يعد بالإمكان تسجيل الدخول به، ولم يعد بإمكان التطبيقات الوصول إليه.

إذا كان هذا التغيير منك، فلا حاجة إلى أي إجراء.

**إذا لم يكن منك، فقد كان شخص آخر يعرف كلمة المرور الخاصة بك.** يرجى التواصل مع المسؤول.

مع أطيب التحيات،
{{app_name}}`,
		},
		"de": {
			Subject: "Ihr Konto wurde gelöscht",
			Body: `Guten Tag {{name}},

Ihr Konto bei {{app_name}} wurde in Ihren Kontoeinstellungen gelöscht. Sie können sich damit nicht mehr anmelden, und Apps erhalten keinen Zugriff mehr darauf.

Falls Sie diese Änderung selbst vorgenommen haben, brauchen Sie nichts zu tun.

**Andernfalls kannte jemand anderes Ihr Passwort.** Wenden Sie sich an Ihre Administration.

Mit freundlichen Grüßen
{{app_name}}`,
		},
		"es": {
			Subject: "Se ha eliminado tu cuenta",
			Body: `Hola, {{name}}:

Tu cuenta de {{app_name}} se ha eliminado desde la configuración de tu cuenta. Ya no puedes iniciar sesión con ella, y las aplicaciones ya no pueden acceder a ella.

Si has hecho este cambio, no necesitas hacer nada.

**Si no has sido tú, otra persona conocía tu contraseña.** Contacta con tu administrador.

Un saludo,
{{app_name}}`,
		},
		"fr": {
			Subject: "Votre compte a été supprimé",
			Body: `Bonjour {{name}},

Votre compte {{app_name}} a été supprimé depuis les paramètres de votre compte. Vous ne pouvez plus vous y connecter, et les applications ne peuvent plus y accéder.

Si vous avez effectué cette modification, vous n’avez rien à faire.

**Sinon, une autre personne connaissait votre mot de passe.** Contactez votre administrateur.

Cordialement,
{{app_name}}`,
		},
		"hi": {
			Subject: "आपका खाता मिटा दिया गया है",
			Body: `नमस्ते {{name}},

खाता सेटिंग से आपका {{app_name}} खाता मिटा दिया गया है। अब इस खाते से लॉग इन नहीं किया जा सकता, और ऐप्लिकेशन भी अब इस तक नहीं पहुंच सकते।

अगर यह बदलाव आपने किया है, तो कुछ और करने की ज़रूरत नहीं है।

**अगर यह बदलाव आपने नहीं किया है, तो किसी और को आपका पासवर्ड पता था।** अपने एडमिन से संपर्क करें।

धन्यवाद,
{{app_name}}`,
		},
		"id": {
			Subject: "Akun Anda telah dihapus",
			Body: `Halo {{name}},

Akun {{app_name}} Anda telah dihapus dari pengaturan akun Anda. Anda tidak dapat lagi masuk dengan akun tersebut, dan aplikasi tidak dapat lagi mengaksesnya.

Jika Anda yang melakukan perubahan ini, Anda tidak perlu melakukan apa pun.

**Jika bukan Anda, orang lain mengetahui kata sandi Anda.** Hubungi administrator Anda.

Salam,
{{app_name}}`,
		},
		//nolint:misspell // the it text: "eliminato" is Italian, not a misspelling of "elimination"
		"it": {
			Subject: "Il tuo account è stato eliminato",
			Body: `Ciao {{name}},

Il tuo account {{app_name}} è stato eliminato dalle impostazioni del tuo account. Non puoi più accedere con questo account e le app non possono più accedervi.

Se hai effettuato tu la modifica, non devi fare nulla.

**Altrimenti, qualcun altro conosceva la tua password.** Contatta il tuo amministratore.

Un saluto,
{{app_name}}`,
		},
		"ja": {
			Subject: "アカウントが削除されました",
			Body: `{{name}} 様

{{app_name}} のアカウントが、アカウント設定から削除されました。このアカウントではログインできなくなり、アプリケーションからこのアカウントにアクセスすることもできなくなりました。

この変更をご自身で行った場合は、対応は不要です。

**ご自身で行っていない場合は、第三者があなたのパスワードを知っていたことになります**。管理者にお問い合わせください。

{{app_name}}`,
		},
		"ko": {
			Subject: "계정이 삭제되었습니다",
			Body: `{{name}} 님, 안녕하세요.

{{app_name}} 계정이 계정 설정에서 삭제되었습니다. 이제 이 계정으로 로그인할 수 없으며, 애플리케이션도 이 계정에 더 이상 접근할 수 없습니다.

직접 변경하셨다면 따로 조치하실 필요가 없습니다.

**직접 변경하지 않으셨다면 다른 사람이 비밀번호를 알고 있었던 것입니다.** 관리자에게 문의하세요.

감사합니다.
{{app_name}}`,
		},
		"pl": {
			Subject: "Usunięto Twoje konto",
			Body: `Dzień dobry {{name}},

Twoje konto w {{app_name}} zostało usunięte w ustawieniach konta. Nie możesz się już na nie zalogować, a aplikacje nie mają już do niego dostępu.

Jeśli to Ty, nie musisz nic robić.

**Jeśli nie, ktoś inny znał Twoje hasło.** Skontaktuj się z administratorem.

Pozdrawiamy
{{app_name}}`,
		},
		"pt-BR": {
			Subject: "Sua conta foi excluída",
			Body: `Olá {{name}},

A sua conta {{app_name}} foi excluída nas configurações da sua conta. Você não pode mais entrar com ela, e os aplicativos não podem mais acessá-la.

Se foi você quem fez essa alteração, não é preciso fazer nada.

**Se não foi você, outra pessoa sabia a sua senha.** Entre em contato com o administrador.

Atenciosamente,
{{app_name}}`,
		},
		"ru": {
			Subject: "Ваш аккаунт удален",
			Body: `Здравствуйте, {{name}}!

Ваш аккаунт в {{app_name}} удален в настройках аккаунта. Войти в него больше нельзя, и приложения больше не могут получить к нему доступ.

Если это сделали вы, ничего делать не нужно.

**Если нет, значит, ваш пароль был известен кому-то еще.** Обратитесь к администратору.

С уважением,
{{app_name}}`,
		},
		"sw": {
			Subject: "Akaunti yako imefutwa",
			Body: "Habari {{name}},\n\n" +
				"Akaunti yako ya {{app_name}} imefutwa kutoka kwenye mipangilio ya akaunti yako. Huwezi tena kuingia nayo, na programu haziwezi tena kupata ufikiaji wake.\n\n" +
				"Ikiwa ulifanya mabadiliko haya, huhitaji kufanya chochote.\n\n" +
				"**Ikiwa hukufanya hivyo, mtu mwingine alijua nenosiri lako.** Wasiliana na msimamizi wako.\n\n" +
				"Kwa heshima,\n{{app_name}}",
		},
		"zh-Hans": {
			Subject: "您的账户已被删除",
			Body: `{{name}}，您好：

您的 {{app_name}} 账户已通过账户设置删除。您无法再使用该账户登录，应用也无法再访问该账户。

如果这是您本人所做的更改，则无需进行任何操作。

**如果不是您本人操作，说明有其他人知道您的密码**。请联系您的管理员。

{{app_name}}`,
		},
	},
}
