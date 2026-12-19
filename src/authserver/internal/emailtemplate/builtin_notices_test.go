package emailtemplate

import (
	"strings"
	"testing"

	"github.com/PuerkitoBio/goquery"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The sixteen account notices are sent from their built-in definitions (#818): each is found by the
// identifier its log records carry (decision 6), offers the app name and the name, and the recovery
// code notice the codes left (decisions 3 and 4), and reads in each language as its template file
// read: its subject, its greeting and its bold warning sentence, signed with the app name.

// noticeText is what a notice reads in one language: its subject, its greeting to a user named Ana,
// and its warning sentence, the one in bold, or for the one notice with none, its first sentence.
type noticeText struct {
	subject, greeting, warning string
}

var noticeTexts = []struct {
	id    string
	langs map[string]noticeText
}{
	{"email_address_changed", map[string]noticeText{
		"ar": {"تم تغيير عنوان بريدك الإلكتروني", "مرحبًا Ana،",
			"إذا لم يكن منك، فقد يكون شخص آخر يعرف كلمة المرور الخاصة بك."},
		"hi": {"आपका ईमेल पता बदल दिया गया है", "नमस्ते Ana,",
			"अगर यह बदलाव आपने नहीं किया है, तो हो सकता है कि किसी और को आपका पासवर्ड पता हो।"},
		"ko": {"이메일 주소가 변경되었습니다", "Ana 님, 안녕하세요.",
			"직접 변경하지 않으셨다면 다른 사람이 비밀번호를 알고 있을 수 있습니다."},
		"zh-Hans": {"您的电子邮件地址已更改", "Ana，您好：",
			"如果不是您本人操作，可能有其他人知道您的密码"},
		"ja": {"メールアドレスが変更されました", "Ana 様",
			"ご自身で行っていない場合は、第三者があなたのパスワードを知っている可能性があります"},
		"en": {"Your email address was changed", "Hello Ana,",
			"If you didn't, someone else may know your password."},
		"de": {"Ihre E-Mail-Adresse wurde geändert", "Guten Tag Ana,",
			"Andernfalls kennt möglicherweise jemand Ihr Passwort."},
		"es": {"Tu dirección de correo electrónico ha cambiado", "Hola, Ana:",
			"Si no has sido tú, puede que otra persona conozca tu contraseña."},
		"fr": {"Votre adresse e-mail a été modifiée", "Bonjour Ana,",
			"Sinon, une autre personne connaît peut-être votre mot de passe."},
		"id": {"Alamat email Anda telah diubah", "Halo Ana,",
			"Jika bukan Anda, orang lain mungkin mengetahui kata sandi Anda."},
		"it": {"Il tuo indirizzo email è stato cambiato", "Ciao Ana,",
			"Altrimenti, qualcun altro potrebbe conoscere la tua password."},
		"pl": {"Zmieniono Twój adres e-mail", "Dzień dobry Ana,", //nolint:misspell // "adres" is Polish, not a misspelling of "address"
			"Jeśli nie, ktoś inny może znać Twoje hasło."},
		"pt-BR": {"Seu endereço de e-mail foi alterado", "Olá Ana,",
			"Se não foi você, outra pessoa pode saber a sua senha."},
		"ru": {"Ваш адрес электронной почты изменен", "Здравствуйте, Ana!",
			"Если нет, возможно, ваш пароль известен кому-то еще."},
		"sw": {"Anwani yako ya barua pepe imebadilishwa", "Habari Ana,",
			"Ikiwa hukufanya hivyo, huenda mtu mwingine anajua nenosiri lako."},
	}},
	{"password_changed", map[string]noticeText{
		"ar": {"تم تغيير كلمة المرور", "مرحبًا Ana،",
			"إذا لم يكن منك، فقد يكون شخص آخر يستخدم حسابك."},
		"hi": {"आपका पासवर्ड बदल दिया गया है", "नमस्ते Ana,",
			"अगर यह बदलाव आपने नहीं किया है, तो हो सकता है कि कोई और आपके खाते का उपयोग कर रहा हो।"},
		"ko": {"비밀번호가 변경되었습니다", "Ana 님, 안녕하세요.",
			"직접 변경하지 않으셨다면 다른 사람이 계정을 사용하고 있을 수 있습니다."},
		"zh-Hans": {"您的密码已更改", "Ana，您好：",
			"如果不是您本人操作，可能有其他人正在使用您的账户"},
		"ja": {"パスワードが変更されました", "Ana 様",
			"ご自身で行っていない場合は、第三者があなたのアカウントを使用している可能性があります"},
		"en": {"Your password was changed", "Hello Ana,",
			"If you didn't, someone else may be using your account."},
		"de": {"Ihr Passwort wurde geändert", "Guten Tag Ana,",
			"Andernfalls verwendet möglicherweise jemand anderes Ihr Konto."},
		"es": {"Tu contraseña ha cambiado", "Hola, Ana:",
			"Si no has sido tú, puede que otra persona esté usando tu cuenta."},
		"fr": {"Votre mot de passe a été modifié", "Bonjour Ana,",
			"Sinon, une autre personne utilise peut-être votre compte."},
		"id": {"Kata sandi Anda telah diubah", "Halo Ana,",
			"Jika bukan Anda, orang lain mungkin sedang menggunakan akun Anda."},
		"it": {"La tua password è stata cambiata", "Ciao Ana,",
			"Altrimenti, qualcun altro potrebbe usare il tuo account."},
		"pl": {"Zmieniono Twoje hasło", "Dzień dobry Ana,",
			"Jeśli nie, ktoś inny może korzystać z Twojego konta."},
		"pt-BR": {"Sua senha foi alterada", "Olá Ana,",
			"Se não foi você, outra pessoa pode estar usando a sua conta."},
		"ru": {"Ваш пароль изменен", "Здравствуйте, Ana!",
			"Если нет, возможно, вашим аккаунтом пользуется кто-то другой."},
		"sw": {"Nenosiri lako limebadilishwa", "Habari Ana,",
			"Ikiwa hukufanya hivyo, huenda mtu mwingine anatumia akaunti yako."},
	}},
	{"password_changed_by_administrator", map[string]noticeText{
		"ar": {"قام أحد المسؤولين بتغيير كلمة المرور الخاصة بك", "مرحبًا Ana،",
			"إذا لم يكن ذلك متوقعًا، يرجى التواصل مع المسؤول."},
		"hi": {"एक एडमिन ने आपका पासवर्ड बदल दिया है", "नमस्ते Ana,",
			"अगर आपको इसकी उम्मीद नहीं थी, तो अपने एडमिन से संपर्क करें।"},
		"ko": {"관리자가 비밀번호를 변경했습니다", "Ana 님, 안녕하세요.",
			"알고 계신 내용이 아니라면 관리자에게 문의하세요."},
		"zh-Hans": {"管理员更改了您的密码", "Ana，您好：",
			"如果您对此并不知情，请联系您的管理员"},
		"ja": {"管理者があなたのパスワードを変更しました", "Ana 様",
			"心当たりがない場合は、管理者にお問い合わせください"},
		"en": {"An administrator changed your password", "Hello Ana,",
			"If you weren't expecting it, contact your administrator."},
		"de": {"Ihr Passwort wurde von der Administration geändert", "Guten Tag Ana,",
			"Falls Sie damit nicht gerechnet haben, wenden Sie sich an Ihre Administration."},
		"es": {"Un administrador ha cambiado tu contraseña", "Hola, Ana:",
			"Si no lo esperabas, contacta con tu administrador."},
		"fr": {"Un administrateur a modifié votre mot de passe", "Bonjour Ana,",
			"Si vous ne vous y attendiez pas, contactez votre administrateur."},
		"id": {"Administrator telah mengubah kata sandi Anda", "Halo Ana,",
			"Jika Anda tidak mengharapkannya, hubungi administrator Anda."},
		"it": {"Un amministratore ha cambiato la tua password", "Ciao Ana,",
			"Se non te lo aspettavi, contatta il tuo amministratore."},
		"pl": {"Administrator zmienił Twoje hasło", "Dzień dobry Ana,",
			"Jeśli się tego nie spodziewasz, skontaktuj się z administratorem."},
		"pt-BR": {"Um administrador alterou a sua senha", "Olá Ana,",
			"Se você não esperava por isso, entre em contato com o administrador."},
		"ru": {"Администратор изменил ваш пароль", "Здравствуйте, Ana!",
			"Если вы этого не ожидали, обратитесь к администратору."},
		"sw": {"Msimamizi amebadilisha nenosiri lako", "Habari Ana,",
			"Ikiwa hukutarajia hili, wasiliana na msimamizi wako."},
	}},
	{"password_reset", map[string]noticeText{
		"ar": {"تمت إعادة تعيين كلمة المرور", "مرحبًا Ana،",
			"إذا لم يكن ذلك منك، فقد يتمكن شخص آخر من قراءة بريدك الإلكتروني واستخدام حسابك."},
		"hi": {"आपका पासवर्ड रीसेट कर दिया गया है", "नमस्ते Ana,",
			"अगर इसे आपने रीसेट नहीं किया है, तो हो सकता है कि कोई और आपके ईमेल पढ़ सकता हो और आपके खाते का उपयोग कर सकता हो।"},
		"ko": {"비밀번호가 재설정되었습니다", "Ana 님, 안녕하세요.",
			"직접 재설정하지 않으셨다면 다른 사람이 이메일을 읽고 계정을 사용할 수 있는 상황일 수 있습니다."},
		"zh-Hans": {"您的密码已重置", "Ana，您好：",
			"如果不是您本人操作，可能有其他人能够阅读您的电子邮件并使用您的账户"},
		"ja": {"パスワードがリセットされました", "Ana 様",
			"ご自身で行っていない場合は、第三者があなたのメールを読み、アカウントを使用できる可能性があります"},
		"en": {"Your password was reset", "Hello Ana,",
			"If you didn't, someone else may be able to read your email and use your account."},
		"de": {"Ihr Passwort wurde zurückgesetzt", "Guten Tag Ana,",
			"Andernfalls kann möglicherweise jemand anderes Ihre E-Mails lesen und Ihr Konto verwenden."},
		"es": {"Tu contraseña se ha restablecido", "Hola, Ana:",
			"Si no has sido tú, puede que otra persona lea tu correo y esté usando tu cuenta."},
		"fr": {"Votre mot de passe a été réinitialisé", "Bonjour Ana,",
			"Sinon, une autre personne lit peut-être vos e-mails et utilise votre compte."},
		"id": {"Kata sandi Anda telah diatur ulang", "Halo Ana,",
			"Jika bukan Anda, orang lain mungkin dapat membaca email Anda dan menggunakan akun Anda."},
		"it": {"La tua password è stata reimpostata", "Ciao Ana,",
			"Altrimenti, qualcun altro potrebbe leggere la tua email e usare il tuo account."},
		"pl": {"Zresetowano Twoje hasło", "Dzień dobry Ana,",
			"Jeśli nie, ktoś inny może mieć dostęp do Twojej poczty e-mail i korzystać z Twojego konta."},
		"pt-BR": {"Sua senha foi redefinida", "Olá Ana,",
			"Se não foi você, outra pessoa pode estar lendo o seu e-mail e usando a sua conta."},
		"ru": {"Ваш пароль сброшен", "Здравствуйте, Ana!",
			"Если нет, возможно, кто-то другой может читать вашу почту и пользоваться вашим аккаунтом."},
		"sw": {"Nenosiri lako limewekwa upya", "Habari Ana,",
			"Ikiwa hukufanya hivyo, huenda mtu mwingine anaweza kusoma barua pepe yako na kutumia akaunti yako."},
	}},
	{"otp_enabled", map[string]noticeText{
		"ar": {"تم إعداد تطبيق مصادقة", "مرحبًا Ana،",
			"إذا لم يكن منك، فقد يكون شخص آخر يعرف كلمة المرور الخاصة بك."},
		"hi": {"ऑथेंटिकेटर ऐप सेट अप किया गया", "नमस्ते Ana,",
			"अगर इसे आपने सेट अप नहीं किया है, तो हो सकता है कि किसी और को आपका पासवर्ड पता हो।"},
		"ko": {"인증 앱이 설정되었습니다", "Ana 님, 안녕하세요.",
			"직접 설정하지 않으셨다면 다른 사람이 비밀번호를 알고 있을 수 있습니다."},
		"zh-Hans": {"已设置身份验证器应用", "Ana，您好：",
			"如果不是您本人操作，可能有其他人知道您的密码"},
		"ja": {"認証アプリが設定されました", "Ana 様",
			"ご自身で行っていない場合は、第三者があなたのパスワードを知っている可能性があります"},
		"en": {"An authenticator app was set up", "Hello Ana,",
			"If you didn't, someone else may know your password."},
		"de": {"Eine Authenticator-App wurde eingerichtet", "Guten Tag Ana,",
			"Andernfalls kennt möglicherweise jemand Ihr Passwort."},
		"es": {"Se ha configurado una aplicación de autenticación", "Hola, Ana:", //nolint:misspell // "factores" is Spanish, not a misspelling of "factors"
			"Si no has sido tú, puede que otra persona conozca tu contraseña."},
		"fr": {"Une application d’authentification a été configurée", "Bonjour Ana,",
			"Sinon, une autre personne connaît peut-être votre mot de passe."},
		"id": {"Aplikasi autentikator telah disiapkan", "Halo Ana,",
			"Jika bukan Anda, orang lain mungkin mengetahui kata sandi Anda."},
		"it": {"È stata configurata un'app di autenticazione", "Ciao Ana,",
			"Altrimenti, qualcun altro potrebbe conoscere la tua password."},
		"pl": {"Skonfigurowano aplikację uwierzytelniającą", "Dzień dobry Ana,",
			"Jeśli nie, ktoś inny może znać Twoje hasło."},
		"pt-BR": {"Um aplicativo autenticador foi configurado", "Olá Ana,",
			"Se não foi você, outra pessoa pode saber a sua senha."},
		"ru": {"Приложение-аутентификатор подключено", "Здравствуйте, Ana!",
			"Если нет, возможно, ваш пароль известен кому-то еще."},
		"sw": {"Programu ya uthibitishaji imewekwa", "Habari Ana,",
			"Ikiwa hukufanya hivyo, huenda mtu mwingine anajua nenosiri lako."},
	}},
	{"otp_disabled", map[string]noticeText{
		"ar": {"تمت إزالة تطبيق المصادقة الخاص بك", "مرحبًا Ana،",
			"إذا لم يكن منك، فقد يكون شخص آخر يعرف كلمة المرور الخاصة بك."},
		"hi": {"आपका ऑथेंटिकेटर ऐप हटा दिया गया", "नमस्ते Ana,",
			"अगर यह बदलाव आपने नहीं किया है, तो हो सकता है कि किसी और को आपका पासवर्ड पता हो।"},
		"ko": {"인증 앱이 삭제되었습니다", "Ana 님, 안녕하세요.",
			"직접 변경하지 않으셨다면 다른 사람이 비밀번호를 알고 있을 수 있습니다."},
		"zh-Hans": {"已移除身份验证器应用", "Ana，您好：",
			"如果不是您本人操作，可能有其他人知道您的密码"},
		"ja": {"認証アプリが削除されました", "Ana 様",
			"ご自身で行っていない場合は、第三者があなたのパスワードを知っている可能性があります"},
		"en": {"Your authenticator app was removed", "Hello Ana,",
			"If you didn't, someone else may know your password."},
		"de": {"Ihre Authenticator-App wurde entfernt", "Guten Tag Ana,",
			"Andernfalls kennt möglicherweise jemand Ihr Passwort."},
		"es": {"Se ha eliminado tu aplicación de autenticación", "Hola, Ana:", //nolint:misspell // "factores" is Spanish, not a misspelling of "factors"
			"Si no has sido tú, puede que otra persona conozca tu contraseña."},
		"fr": {"Votre application d’authentification a été supprimée", "Bonjour Ana,",
			"Sinon, une autre personne connaît peut-être votre mot de passe."},
		"id": {"Aplikasi autentikator Anda telah dihapus", "Halo Ana,",
			"Jika bukan Anda, orang lain mungkin mengetahui kata sandi Anda."},
		"it": {"La tua app di autenticazione è stata rimossa", "Ciao Ana,",
			"Altrimenti, qualcun altro potrebbe conoscere la tua password."},
		"pl": {"Usunięto Twoją aplikację uwierzytelniającą", "Dzień dobry Ana,",
			"Jeśli nie, ktoś inny może znać Twoje hasło."},
		"pt-BR": {"Seu aplicativo autenticador foi removido", "Olá Ana,",
			"Se não foi você, outra pessoa pode saber a sua senha."},
		"ru": {"Приложение-аутентификатор удалено", "Здравствуйте, Ana!",
			"Если нет, возможно, ваш пароль известен кому-то еще."},
		"sw": {"Programu yako ya uthibitishaji imeondolewa", "Habari Ana,",
			"Ikiwa hukufanya hivyo, huenda mtu mwingine anajua nenosiri lako."},
	}},
	{"otp_disabled_by_administrator", map[string]noticeText{
		"ar": {"أزال أحد المسؤولين تطبيق المصادقة الخاص بك", "مرحبًا Ana،",
			"إذا لم يكن ذلك متوقعًا، يرجى التواصل مع المسؤول."},
		"hi": {"एडमिन ने आपका ऑथेंटिकेटर ऐप हटा दिया", "नमस्ते Ana,",
			"अगर आपको इसकी उम्मीद नहीं थी, तो अपने एडमिन से संपर्क करें।"},
		"ko": {"관리자가 인증 앱을 삭제했습니다", "Ana 님, 안녕하세요.",
			"알고 계신 내용이 아니라면 관리자에게 문의하세요."},
		"zh-Hans": {"管理员已移除您的身份验证器应用", "Ana，您好：",
			"如果您对此并不知情，请联系您的管理员"},
		"ja": {"管理者が認証アプリを削除しました", "Ana 様",
			"心当たりがない場合は、管理者にお問い合わせください"},
		"en": {"An administrator removed your authenticator app", "Hello Ana,",
			"If you weren't expecting it, contact your administrator."},
		"de": {"Die Administration hat Ihre Authenticator-App entfernt", "Guten Tag Ana,",
			"Falls Sie damit nicht gerechnet haben, wenden Sie sich an Ihre Administration."},
		"es": {"Un administrador ha eliminado tu aplicación de autenticación", "Hola, Ana:", //nolint:misspell // "factores" is Spanish, not a misspelling of "factors"
			"Si no lo esperabas, contacta con tu administrador."},
		"fr": {"Un administrateur a supprimé votre application d’authentification", "Bonjour Ana,",
			"Si vous ne vous y attendiez pas, contactez votre administrateur."},
		"id": {"Administrator telah menghapus aplikasi autentikator Anda", "Halo Ana,",
			"Jika Anda tidak mengharapkannya, hubungi administrator Anda."},
		"it": {"Un amministratore ha rimosso la tua app di autenticazione", "Ciao Ana,",
			"Se non te lo aspettavi, contatta il tuo amministratore."},
		"pl": {"Administrator usunął Twoją aplikację uwierzytelniającą", "Dzień dobry Ana,",
			"Jeśli się tego nie spodziewasz, skontaktuj się z administratorem."},
		"pt-BR": {"Um administrador removeu seu aplicativo autenticador", "Olá Ana,",
			"Se você não esperava por isso, entre em contato com o administrador."},
		"ru": {"Администратор удалил ваше приложение-аутентификатор", "Здравствуйте, Ana!",
			"Если вы этого не ожидали, обратитесь к администратору."},
		"sw": {"Msimamizi ameondoa programu yako ya uthibitishaji", "Habari Ana,",
			"Ikiwa hukutarajia hili, wasiliana na msimamizi wako."},
	}},
	{"otp_lockout", map[string]noticeText{
		"ar": {"تم تعطيل تطبيق المصادقة بعد إدخال رموز خاطئة كثيرة", "مرحبًا Ana،",
			"لم يكن من الممكن إدخال هذه الرموز إلا بعد كلمة المرور الخاصة بك، لذا قد يكون شخص آخر يعرفها."},
		"hi": {"बहुत ज़्यादा गलत कोड के बाद आपका ऑथेंटिकेटर बंद कर दिया गया है", "नमस्ते Ana,",
			"ये कोड आपका पासवर्ड दर्ज होने के बाद ही दर्ज किए जा सकते थे, इसलिए हो सकता है कि किसी और को आपका पासवर्ड पता हो।"},
		"ko": {"잘못된 코드가 여러 번 입력되어 인증 앱이 사용 중지되었습니다", "Ana 님, 안녕하세요.",
			"이 코드는 비밀번호를 입력한 뒤에만 입력할 수 있으므로, 다른 사람이 비밀번호를 알고 있을 수 있습니다."},
		"zh-Hans": {"多次输入错误的一次性验证码后，您的身份验证器应用已被停用", "Ana，您好：",
			"这些验证码只有在输入密码之后才能输入，因此可能有其他人知道您的密码"},
		"ja": {"誤ったコードが続けて入力されたため、認証アプリが無効になりました", "Ana 様",
			"これらのコードはパスワードの入力後にしか入力できないため、第三者があなたのパスワードを知っている可能性があります"},
		"en": {"Your authenticator was disabled after too many wrong codes", "Hello Ana,",
			"Those codes could only be entered after your password, so someone else may know it."},
		"de": {"Ihre Authenticator-App wurde nach zu vielen falschen Codes deaktiviert", "Guten Tag Ana,",
			"Diese Codes konnten nur nach Ihrem Passwort eingegeben werden, also kennt möglicherweise jemand Ihr Passwort."},
		"es": {"Tu aplicación de autenticación se ha bloqueado tras demasiados códigos incorrectos", "Hola, Ana:",
			"Esos códigos solo se podían introducir después de tu contraseña, así que puede que otra persona la conozca."},
		"fr": {"Votre application d’authentification a été bloquée après trop de codes erronés", "Bonjour Ana,",
			"Ces codes ne pouvaient être saisis qu’après votre mot de passe, une autre personne le connaît donc peut-être."},
		"id": {"Aplikasi autentikator Anda dinonaktifkan setelah terlalu banyak kode salah", "Halo Ana,",
			"Kode tersebut hanya dapat dimasukkan setelah kata sandi Anda, jadi orang lain mungkin mengetahuinya."},
		"it": {"La tua app di autenticazione è stata bloccata dopo troppi codici errati", "Ciao Ana,",
			"Quei codici si potevano inserire solo dopo la password, quindi qualcun altro potrebbe conoscerla."},
		"pl": {"Wyłączono Twoją aplikację uwierzytelniającą po zbyt wielu błędnych kodach", "Dzień dobry Ana,",
			"Te kody można było wpisać dopiero po haśle, więc ktoś inny może znać Twoje hasło."},
		"pt-BR": {"Seu aplicativo autenticador foi bloqueado após muitos códigos errados", "Olá Ana,",
			"Esses códigos só podiam ser digitados depois da sua senha, então outra pessoa pode saber a sua senha."},
		"ru": {"Приложение-аутентификатор отключено из-за слишком большого числа неверных кодов", "Здравствуйте, Ana!",
			"Эти коды можно было ввести только после пароля, поэтому, возможно, ваш пароль известен кому-то еще."},
		"sw": {"Programu yako ya uthibitishaji imezimwa baada ya misimbo mingi isiyo sahihi", "Habari Ana,",
			"Misimbo hiyo iliweza kuingizwa baada ya nenosiri lako pekee, kwa hivyo huenda mtu mwingine analijua."},
	}},
	{"recovery_code_used", map[string]noticeText{
		"ar": {"تم استخدام رمز استرداد لتسجيل الدخول", "مرحبًا Ana،",
			"إذا لم يكن ذلك منك، فقد يكون شخص آخر يعرف كلمة المرور الخاصة بك ولديه رموز الاسترداد الخاصة بك."},
		"hi": {"लॉग इन के लिए एक रिकवरी कोड का उपयोग किया गया", "नमस्ते Ana,",
			"अगर यह लॉग इन आपने नहीं किया था, तो हो सकता है कि किसी और को आपका पासवर्ड पता हो और उसके पास आपके रिकवरी कोड भी हों।"},
		"ko": {"로그인에 복구 코드가 사용되었습니다", "Ana 님, 안녕하세요.",
			"본인이 아니라면 다른 사람이 비밀번호를 알고 있으며 복구 코드도 가지고 있을 수 있습니다."},
		"zh-Hans": {"已使用恢复代码登录", "Ana，您好：",
			"如果不是您本人，可能有其他人知道您的密码并持有您的恢复代码"},
		"ja": {"ログインにリカバリーコードが使用されました", "Ana 様",
			"ご自身でない場合は、第三者があなたのパスワードを知っていて、リカバリーコードも持っている可能性があります"},
		"en": {"A recovery code was used to sign in", "Hello Ana,",
			"If it wasn't you, someone else may know your password and have your recovery codes."},
		"de": {"Für die Anmeldung wurde ein Wiederherstellungscode verwendet", "Guten Tag Ana,",
			"Andernfalls kennt möglicherweise jemand Ihr Passwort und hat Ihre Wiederherstellungscodes."},
		"es": {"Se ha usado un código de recuperación para iniciar sesión", "Hola, Ana:",
			"Si no has sido tú, puede que otra persona conozca tu contraseña y tenga tus códigos de recuperación."},
		"fr": {"Un code de récupération a été utilisé pour vous connecter", "Bonjour Ana,",
			"Sinon, une autre personne connaît peut-être votre mot de passe et possède vos codes de récupération."},
		"id": {"Kode pemulihan digunakan untuk masuk", "Halo Ana,",
			"Jika bukan Anda, orang lain mungkin mengetahui kata sandi Anda dan memiliki kode pemulihan Anda."},
		"it": {"È stato usato un codice di recupero per accedere", "Ciao Ana,",
			"Altrimenti, qualcun altro potrebbe conoscere la tua password e avere i tuoi codici di recupero."},
		"pl": {"Do logowania użyto kodu odzyskiwania", "Dzień dobry Ana,",
			"Jeśli to nie Ty, ktoś inny może znać Twoje hasło i mieć Twoje kody odzyskiwania."},
		"pt-BR": {"Um código de recuperação foi usado para entrar", "Olá Ana,",
			"Se não foi você, outra pessoa pode saber a sua senha e ter os seus códigos de recuperação."},
		"ru": {"Для входа использован код восстановления", "Здравствуйте, Ana!",
			"Если это были не вы, возможно, кто-то другой знает ваш пароль и получил доступ к вашим кодам восстановления."},
		"sw": {"Msimbo wa kurejesha akaunti umetumika kuingia", "Habari Ana,",
			"Ikiwa hukuwa wewe, huenda mtu mwingine anajua nenosiri lako na ana misimbo yako ya kurejesha akaunti."},
	}},
	{"recovery_codes_created", map[string]noticeText{
		"en": {"Your recovery codes were created", "Hello Ana,",
			"If you weren't expecting this, someone else may know your password."},
		"ar": {"تم إنشاء رموز الاسترداد الخاصة بك", "مرحبًا Ana،",
			"إذا لم يكن ذلك متوقعًا، فقد يكون شخص آخر يعرف كلمة المرور الخاصة بك."},
		"de": {"Ihre Wiederherstellungscodes wurden erstellt", "Guten Tag Ana,",
			"Falls Sie damit nicht gerechnet haben, kennt möglicherweise jemand Ihr Passwort."},
		"es": {"Se han creado tus códigos de recuperación", "Hola, Ana:",
			"Si no lo esperabas, puede que otra persona conozca tu contraseña."},
		"fr": {"Vos codes de récupération ont été créés", "Bonjour Ana,",
			"Si vous ne vous y attendiez pas, une autre personne connaît peut-être votre mot de passe."},
		"hi": {"आपके रिकवरी कोड बनाए गए", "नमस्ते Ana,",
			"अगर आपको इसकी उम्मीद नहीं थी, तो हो सकता है कि किसी और को आपका पासवर्ड पता हो।"},
		"id": {"Kode pemulihan Anda telah dibuat", "Halo Ana,",
			"Jika Anda tidak mengharapkannya, orang lain mungkin mengetahui kata sandi Anda."},
		"it": {"I tuoi codici di recupero sono stati creati", "Ciao Ana,",
			"Se non te lo aspettavi, qualcun altro potrebbe conoscere la tua password."},
		"ja": {"リカバリーコードが作成されました", "Ana 様",
			"心当たりがない場合は、第三者があなたのパスワードを知っている可能性があります"},
		"ko": {"복구 코드가 생성되었습니다", "Ana 님, 안녕하세요.",
			"알고 계신 내용이 아니라면 다른 사람이 비밀번호를 알고 있을 수 있습니다."},
		"pl": {"Utworzono Twoje kody odzyskiwania", "Dzień dobry Ana,",
			"Jeśli się tego nie spodziewasz, ktoś inny może znać Twoje hasło."},
		"pt-BR": {"Seus códigos de recuperação foram criados", "Olá Ana,",
			"Se você não esperava por isso, outra pessoa pode saber a sua senha."},
		"ru": {"Коды восстановления созданы", "Здравствуйте, Ana!",
			"Если вы этого не ожидали, возможно, кто-то другой знает ваш пароль."},
		"sw": {"Misimbo yako ya kurejesha akaunti imeundwa", "Habari Ana,",
			"Ikiwa hukutarajia hili, huenda mtu mwingine anajua nenosiri lako."},
		"zh-Hans": {"已生成恢复代码", "Ana，您好：",
			"如果您对此并不知情，可能有其他人知道您的密码"},
	}},
	{"recovery_codes_removed", map[string]noticeText{
		"en": {"Your recovery codes were removed", "Hello Ana,",
			"If you weren't expecting it, contact your administrator."},
		"ar": {"تمت إزالة رموز الاسترداد الخاصة بك", "مرحبًا Ana،",
			"إذا لم يكن ذلك متوقعًا، يرجى التواصل مع المسؤول."},
		"de": {"Ihre Wiederherstellungscodes wurden entfernt", "Guten Tag Ana,",
			"Falls Sie damit nicht gerechnet haben, wenden Sie sich an Ihre Administration."},
		"es": {"Se han eliminado tus códigos de recuperación", "Hola, Ana:",
			"Si no lo esperabas, contacta con tu administrador."},
		"fr": {"Vos codes de récupération ont été supprimés", "Bonjour Ana,",
			"Si vous ne vous y attendiez pas, contactez votre administrateur."},
		"hi": {"आपके रिकवरी कोड हटा दिए गए", "नमस्ते Ana,",
			"अगर आपको इसकी उम्मीद नहीं थी, तो अपने एडमिन से संपर्क करें।"},
		"id": {"Kode pemulihan Anda telah dihapus", "Halo Ana,",
			"Jika Anda tidak mengharapkannya, hubungi administrator Anda."},
		"it": {"I tuoi codici di recupero sono stati rimossi", "Ciao Ana,",
			"Se non te lo aspettavi, contatta il tuo amministratore."},
		"ja": {"リカバリーコードが削除されました", "Ana 様",
			"心当たりがない場合は、管理者にお問い合わせください"},
		"ko": {"복구 코드가 삭제되었습니다", "Ana 님, 안녕하세요.",
			"알고 계신 내용이 아니라면 관리자에게 문의하세요."},
		"pl": {"Usunięto Twoje kody odzyskiwania", "Dzień dobry Ana,",
			"Jeśli się tego nie spodziewasz, skontaktuj się z administratorem."},
		"pt-BR": {"Seus códigos de recuperação foram removidos", "Olá Ana,",
			"Se você não esperava por isso, entre em contato com o administrador."},
		"ru": {"Коды восстановления удалены", "Здравствуйте, Ana!",
			"Если вы этого не ожидали, обратитесь к администратору."},
		"sw": {"Misimbo yako ya kurejesha akaunti imeondolewa", "Habari Ana,",
			"Ikiwa hukutarajia hili, wasiliana na msimamizi wako."},
		"zh-Hans": {"已移除恢复代码", "Ana，您好：",
			"如果您对此并不知情，请联系您的管理员"},
	}},
	{"recovery_codes_removed_by_administrator", map[string]noticeText{
		"en": {"An administrator removed your recovery codes", "Hello Ana,",
			"If you weren't expecting it, contact your administrator."},
		"ar": {"أزال أحد المسؤولين رموز الاسترداد الخاصة بك", "مرحبًا Ana،",
			"إذا لم يكن ذلك متوقعًا، يرجى التواصل مع المسؤول."},
		"de": {"Die Administration hat Ihre Wiederherstellungscodes entfernt", "Guten Tag Ana,",
			"Falls Sie damit nicht gerechnet haben, wenden Sie sich an Ihre Administration."},
		"es": {"Un administrador ha eliminado tus códigos de recuperación", "Hola, Ana:",
			"Si no lo esperabas, contacta con tu administrador."},
		"fr": {"Un administrateur a supprimé vos codes de récupération", "Bonjour Ana,",
			"Si vous ne vous y attendiez pas, contactez votre administrateur."},
		"hi": {"एडमिन ने आपके रिकवरी कोड हटा दिए", "नमस्ते Ana,",
			"अगर आपको इसकी उम्मीद नहीं थी, तो अपने एडमिन से संपर्क करें।"},
		"id": {"Administrator telah menghapus kode pemulihan Anda", "Halo Ana,",
			"Jika Anda tidak mengharapkannya, hubungi administrator Anda."},
		"it": {"Un amministratore ha rimosso i tuoi codici di recupero", "Ciao Ana,",
			"Se non te lo aspettavi, contatta il tuo amministratore."},
		"ja": {"管理者がリカバリーコードを削除しました", "Ana 様",
			"心当たりがない場合は、管理者にお問い合わせください"},
		"ko": {"관리자가 복구 코드를 삭제했습니다", "Ana 님, 안녕하세요.",
			"알고 계신 내용이 아니라면 관리자에게 문의하세요."},
		"pl": {"Administrator usunął Twoje kody odzyskiwania", "Dzień dobry Ana,",
			"Jeśli się tego nie spodziewasz, skontaktuj się z administratorem."},
		"pt-BR": {"Um administrador removeu seus códigos de recuperação", "Olá Ana,",
			"Se você não esperava por isso, entre em contato com o administrador."},
		"ru": {"Администратор удалил ваши коды восстановления", "Здравствуйте, Ana!",
			"Если вы этого не ожидали, обратитесь к администратору."},
		"sw": {"Msimamizi ameondoa misimbo yako ya kurejesha akaunti", "Habari Ana,",
			"Ikiwa hukutarajia hili, wasiliana na msimamizi wako."},
		"zh-Hans": {"管理员已移除您的恢复代码", "Ana，您好：",
			"如果您对此并不知情，请联系您的管理员"},
	}},
	{"recovery_codes_lockout", map[string]noticeText{
		"en": {"Your recovery codes were disabled", "Hello Ana,",
			"If you weren't expecting this, someone else may know your password."},
		"ar": {"تم تعطيل رموز الاسترداد الخاصة بك", "مرحبًا Ana،",
			"إذا لم يكن ذلك متوقعًا، فقد يكون شخص آخر يعرف كلمة المرور الخاصة بك."},
		"de": {"Ihre Wiederherstellungscodes wurden deaktiviert", "Guten Tag Ana,",
			"Falls Sie damit nicht gerechnet haben, kennt möglicherweise jemand Ihr Passwort."},
		"es": {"Se han bloqueado tus códigos de recuperación", "Hola, Ana:",
			"Si no lo esperabas, puede que otra persona conozca tu contraseña."},
		"fr": {"Vos codes de récupération ont été bloqués", "Bonjour Ana,",
			"Si vous ne vous y attendiez pas, une autre personne connaît peut-être votre mot de passe."},
		"hi": {"आपके रिकवरी कोड बंद कर दिए गए", "नमस्ते Ana,",
			"अगर आपको इसकी उम्मीद नहीं थी, तो हो सकता है कि किसी और को आपका पासवर्ड पता हो।"},
		"id": {"Kode pemulihan Anda dinonaktifkan", "Halo Ana,",
			"Jika Anda tidak mengharapkannya, orang lain mungkin mengetahui kata sandi Anda."},
		"it": {"I tuoi codici di recupero sono stati bloccati", "Ciao Ana,",
			"Se non te lo aspettavi, qualcun altro potrebbe conoscere la tua password."},
		"ja": {"リカバリーコードが無効になりました", "Ana 様",
			"心当たりがない場合は、第三者があなたのパスワードを知っている可能性があります"},
		"ko": {"복구 코드 사용이 중지되었습니다", "Ana 님, 안녕하세요.",
			"알고 계신 내용이 아니라면 다른 사람이 비밀번호를 알고 있을 수 있습니다."},
		"pl": {"Wyłączono Twoje kody odzyskiwania", "Dzień dobry Ana,",
			"Jeśli się tego nie spodziewasz, ktoś inny może znać Twoje hasło."},
		"pt-BR": {"Seus códigos de recuperação foram desativados", "Olá Ana,",
			"Se você não esperava por isso, outra pessoa pode saber a sua senha."},
		"ru": {"Коды восстановления отключены", "Здравствуйте, Ana!",
			"Если вы этого не ожидали, возможно, кто-то другой знает ваш пароль."},
		"sw": {"Misimbo yako ya kurejesha akaunti imezimwa", "Habari Ana,",
			"Ikiwa hukutarajia hili, huenda mtu mwingine anajua nenosiri lako."},
		"zh-Hans": {"恢复代码已停用", "Ana，您好：",
			"如果您对此并不知情，可能有其他人知道您的密码"},
	}},
	{"recovery_codes_replaced", map[string]noticeText{
		"ar": {"تم استبدال رموز الاسترداد", "مرحبًا Ana،",
			"إذا لم يكن ذلك منك، فقد يكون شخص آخر يعرف كلمة المرور الخاصة بك."},
		"hi": {"आपके रिकवरी कोड बदल दिए गए हैं", "नमस्ते Ana,",
			"अगर इसे आपने नहीं बनाया है, तो हो सकता है कि किसी और को आपका पासवर्ड पता हो।"},
		"ko": {"복구 코드가 교체되었습니다", "Ana 님, 안녕하세요.",
			"직접 만들지 않으셨다면 다른 사람이 비밀번호를 알고 있을 수 있습니다."},
		"zh-Hans": {"您的恢复代码已更换", "Ana，您好：",
			"如果不是您本人操作，可能有其他人知道您的密码"},
		"ja": {"リカバリーコードが再発行されました", "Ana 様",
			"ご自身で行っていない場合は、第三者があなたのパスワードを知っている可能性があります"},
		"en": {"Your recovery codes were replaced", "Hello Ana,",
			"If you didn't, someone else may know your password."},
		"de": {"Ihre Wiederherstellungscodes wurden ersetzt", "Guten Tag Ana,",
			"Andernfalls kennt möglicherweise jemand Ihr Passwort."},
		"es": {"Se han sustituido tus códigos de recuperación", "Hola, Ana:",
			"Si no has sido tú, puede que otra persona conozca tu contraseña."},
		"fr": {"Vos codes de récupération ont été remplacés", "Bonjour Ana,",
			"Sinon, une autre personne connaît peut-être votre mot de passe."},
		"id": {"Kode pemulihan Anda telah diganti", "Halo Ana,",
			"Jika bukan Anda, orang lain mungkin mengetahui kata sandi Anda."},
		"it": {"I tuoi codici di recupero sono stati sostituiti", "Ciao Ana,",
			"Altrimenti, qualcun altro potrebbe conoscere la tua password."},
		"pl": {"Zastąpiono Twoje kody odzyskiwania", "Dzień dobry Ana,",
			"Jeśli nie, ktoś inny może znać Twoje hasło."},
		"pt-BR": {"Seus códigos de recuperação foram substituídos", "Olá Ana,",
			"Se não foi você, outra pessoa pode saber a sua senha."},
		"ru": {"Ваши коды восстановления заменены", "Здравствуйте, Ana!",
			"Если нет, возможно, ваш пароль известен кому-то еще."},
		"sw": {"Misimbo yako ya kurejesha akaunti imebadilishwa", "Habari Ana,",
			"Ikiwa hukufanya hivyo, huenda mtu mwingine anajua nenosiri lako."},
	}},
	{"account_deleted", map[string]noticeText{
		"ar": {"تم حذف حسابك", "مرحبًا Ana،",
			"إذا لم يكن منك، فقد كان شخص آخر يعرف كلمة المرور الخاصة بك."},
		"hi": {"आपका खाता मिटा दिया गया है", "नमस्ते Ana,",
			"अगर यह बदलाव आपने नहीं किया है, तो किसी और को आपका पासवर्ड पता था।"},
		"ko": {"계정이 삭제되었습니다", "Ana 님, 안녕하세요.",
			"직접 변경하지 않으셨다면 다른 사람이 비밀번호를 알고 있었던 것입니다."},
		"zh-Hans": {"您的账户已被删除", "Ana，您好：",
			"如果不是您本人操作，说明有其他人知道您的密码"},
		"ja": {"アカウントが削除されました", "Ana 様",
			"ご自身で行っていない場合は、第三者があなたのパスワードを知っていたことになります"},
		"en": {"Your account was deleted", "Hello Ana,",
			"If you didn't, someone else knew your password."},
		"de": {"Ihr Konto wurde gelöscht", "Guten Tag Ana,",
			"Andernfalls kannte jemand anderes Ihr Passwort."},
		"es": {"Se ha eliminado tu cuenta", "Hola, Ana:",
			"Si no has sido tú, otra persona conocía tu contraseña."},
		"fr": {"Votre compte a été supprimé", "Bonjour Ana,",
			"Sinon, une autre personne connaissait votre mot de passe."},
		"id": {"Akun Anda telah dihapus", "Halo Ana,",
			"Jika bukan Anda, orang lain mengetahui kata sandi Anda."},
		"it": {"Il tuo account è stato eliminato", "Ciao Ana,", //nolint:misspell // "eliminato" is Italian, not a misspelling of "elimination"
			"Altrimenti, qualcun altro conosceva la tua password."},
		"pl": {"Usunięto Twoje konto", "Dzień dobry Ana,",
			"Jeśli nie, ktoś inny znał Twoje hasło."},
		"pt-BR": {"Sua conta foi excluída", "Olá Ana,",
			"Se não foi você, outra pessoa sabia a sua senha."},
		"ru": {"Ваш аккаунт удален", "Здравствуйте, Ana!",
			"Если нет, значит, ваш пароль был известен кому-то еще."},
		"sw": {"Akaunti yako imefutwa", "Habari Ana,",
			"Ikiwa hukufanya hivyo, mtu mwingine alijua nenosiri lako."},
	}},
	{"account_deleted_by_administrator", map[string]noticeText{
		"ar": {"قام أحد المسؤولين بحذف حسابك", "مرحبًا Ana،",
			"قام أحد المسؤولين بحذف حسابك في Acme Portal. لم يعد بالإمكان تسجيل الدخول به."},
		"hi": {"एक एडमिन ने आपका खाता मिटा दिया है", "नमस्ते Ana,",
			"एक एडमिन ने आपका Acme Portal खाता मिटा दिया है। अब इस खाते से लॉग इन नहीं किया जा सकता।"},
		"ko": {"관리자가 계정을 삭제했습니다", "Ana 님, 안녕하세요.",
			"관리자가 Acme Portal 계정을 삭제했습니다. 이제 이 계정으로 로그인할 수 없습니다."},
		"zh-Hans": {"管理员删除了您的账户", "Ana，您好：",
			"管理员删除了您的 Acme Portal 账户。您无法再使用该账户登录。"},
		"ja": {"管理者があなたのアカウントを削除しました", "Ana 様",
			"管理者が Acme Portal のアカウントを削除しました。このアカウントではログインできなくなりました。"},
		"en": {"An administrator deleted your account", "Hello Ana,",
			"An administrator deleted your Acme Portal account. You can no longer sign in with it."},
		"de": {"Ihr Konto wurde von der Administration gelöscht", "Guten Tag Ana,",
			"die Administration hat Ihr Konto bei Acme Portal gelöscht. Sie können sich damit nicht mehr anmelden."},
		"es": {"Un administrador ha eliminado tu cuenta", "Hola, Ana:",
			"Un administrador ha eliminado tu cuenta de Acme Portal. Ya no puedes iniciar sesión con ella."},
		"fr": {"Un administrateur a supprimé votre compte", "Bonjour Ana,",
			"Un administrateur a supprimé votre compte Acme Portal. Vous ne pouvez plus vous y connecter."},
		"id": {"Administrator telah menghapus akun Anda", "Halo Ana,",
			"Administrator telah menghapus akun Acme Portal Anda. Anda tidak dapat lagi masuk dengan akun tersebut."},
		"it": {"Un amministratore ha eliminato il tuo account", "Ciao Ana,", //nolint:misspell // "eliminato" is Italian, not a misspelling of "elimination"
			"Un amministratore ha eliminato il tuo account Acme Portal. Non puoi più accedere con questo account."}, //nolint:misspell // "eliminato" is Italian, not a misspelling of "elimination"
		"pl": {"Administrator usunął Twoje konto", "Dzień dobry Ana,",
			"Administrator usunął Twoje konto w Acme Portal. Nie możesz się już na nie zalogować."},
		"pt-BR": {"Um administrador excluiu a sua conta", "Olá Ana,",
			"Um administrador excluiu a sua conta Acme Portal. Você não pode mais entrar com ela."},
		"ru": {"Администратор удалил ваш аккаунт", "Здравствуйте, Ana!",
			"Администратор удалил ваш аккаунт в Acme Portal. Войти в него больше нельзя."},
		"sw": {"Msimamizi amefuta akaunti yako", "Habari Ana,",
			"Msimamizi amefuta akaunti yako ya Acme Portal. Huwezi tena kuingia nayo."},
	}},
}

func TestBuiltIns_TheSixteenNotices(t *testing.T) {
	for _, tc := range noticeTexts {
		t.Run(tc.id, func(t *testing.T) {
			email := builtInByID(t, tc.id)
			want := []Placeholder{{Name: AppName}, {Name: Name}}
			if tc.id == "recovery_code_used" {
				want = append(want, Placeholder{Name: CodesLeft})
			}
			assert.Equal(t, want, email.Placeholders)
			assert.False(t, email.HasButton(), "a notice draws no button")
			require.Len(t, tc.langs, len(builtInLanguages))

			for lang, text := range tc.langs {
				t.Run(lang, func(t *testing.T) {
					subject, body := renderedIn(t, email, lang, testValues)
					assert.Equal(t, text.subject, subject)
					doc, err := goquery.NewDocumentFromReader(strings.NewReader(body))
					require.NoError(t, err)
					assert.Equal(t, text.greeting, doc.Find("p").First().Text())
					if tc.id == "account_deleted_by_administrator" {
						assert.Equal(t, text.warning, doc.Find("p").Eq(1).Text())
					} else {
						assert.Equal(t, text.warning, doc.Find("strong").Text(), "the warning sentence stays bold")
					}
					assert.True(t, strings.HasSuffix(body, signature(lang)+"\n"), "signed with the app name: %s", body)
					assert.Zero(t, doc.Find("a").Length(), "a notice carries no link")
				})
			}
		})
	}
}

// The recovery code notice gives the codes left as a number, in one sentence and one advice
// sentence that read the same for any count (#818 decision 4): the wording that changed with none,
// one or more left is given up.
func TestRecoveryCodeUsed_OneWordingForEveryCount(t *testing.T) {
	for _, tc := range []struct {
		lang, left, advice string
	}{
		{"en", "Unused recovery codes left: %s.",
			"If it was you, check your sign-in methods and get a new set of recovery codes in your account settings if needed."},
		{"de", "Verbleibende unbenutzte Wiederherstellungscodes: %s.",
			"Wenn Sie das waren, prüfen Sie Ihre Anmeldemethoden und erstellen Sie bei Bedarf in Ihren Kontoeinstellungen neue Wiederherstellungscodes."},
		{"es", "Códigos de recuperación sin usar restantes: %s.",
			"Si has sido tú, revisa tus métodos de inicio de sesión y obtén un nuevo conjunto de códigos de recuperación en la configuración de tu cuenta si lo necesitas."},
		{"fr", "Codes de récupération inutilisés restants\u00a0: %s.",
			"Si c’était vous, vérifiez vos méthodes de connexion et obtenez si nécessaire un nouveau jeu de codes de récupération dans les paramètres de votre compte."},
		{"id", "Sisa kode pemulihan yang belum digunakan: %s.",
			"Jika Anda yang masuk, periksa metode masuk Anda dan dapatkan satu set kode pemulihan baru di pengaturan akun jika perlu."},
		{"it", "Codici di recupero inutilizzati rimasti: %s.",
			"Se hai effettuato tu l'accesso, controlla i metodi di accesso e, se necessario, ottieni un nuovo set di codici di recupero dalle impostazioni del tuo account."},
		{"ja", "未使用のリカバリーコードは残り %s 個です。",
			"ご自身でログインした場合は、ログイン方法を確認し、必要に応じてアカウント設定で新しいリカバリーコードを取得してください。"},
		{"pl", "Pozostałe nieużyte kody odzyskiwania: %s.",
			"Jeśli to Ty, sprawdź swoje metody logowania i w razie potrzeby wygeneruj nowy zestaw kodów odzyskiwania w ustawieniach konta."},
		{"pt-BR", "Códigos de recuperação sem uso restantes: %s.",
			"Se foi você, confira seus métodos de acesso e, se necessário, gere um novo conjunto de códigos de recuperação nas configurações da sua conta."},
		{"ru", "Осталось неиспользованных кодов восстановления: %s.",
			"Если это были вы, проверьте способы входа и при необходимости создайте новый набор кодов восстановления в настройках аккаунта."},
		{"hi", "अभी तक उपयोग न किए गए रिकवरी कोड: %s।",
			"अगर आपने लॉग इन किया था, तो लॉग इन के अपने तरीके जांचें और ज़रूरत पड़ने पर खाता सेटिंग में रिकवरी कोड का नया सेट लें।"},
		{"ko", "사용하지 않은 복구 코드가 %s개 남아 있습니다.",
			"직접 로그인하셨다면 로그인 방법을 확인하고 필요한 경우 계정 설정에서 새 복구 코드 세트를 받으세요."},
		{"zh-Hans", "还剩%s个未使用的恢复代码。",
			"如果是您本人操作，请检查您的登录方式，并根据需要在账户设置中获取一组新的恢复代码。"},
		{"sw", "Misimbo ya kurejesha akaunti ambayo haijatumika iliyobaki: %s.",
			"Ikiwa ni wewe, kagua njia zako za kuingia na upate seti mpya ya misimbo ya kurejesha akaunti katika mipangilio ya akaunti yako ikihitajika."},
	} {
		for _, left := range []struct {
			count int
			text  string
		}{{0, "0"}, {1, "1"}, {9, "9"}} {
			t.Run(tc.lang+"/"+left.text, func(t *testing.T) {
				values := testValues
				values.CodesLeft = left.count
				_, body := renderedIn(t, builtInByID(t, "recovery_code_used"), tc.lang, values)
				assert.Contains(t, body, strings.Replace(tc.left, "%s", left.text, 1)+"</p>")
				assert.Contains(t, body, tc.advice+"</p>")
			})
		}
	}
}

// Every one of the 24 emails is sent from its built-in definition, by the identifiers of decision 6.
func TestBuiltIns_EmailIdentifiers(t *testing.T) {
	var ids []string
	for _, email := range BuiltIns() {
		ids = append(ids, email.ID)
	}
	assert.ElementsMatch(t, []string{
		"password_reset_link", "activation_link", "welcome", "registration_existing_account",
		"verification_code", "new_user_setup", "test",
		"email_address_changed", "username_changed", "password_changed", "password_changed_by_administrator", "password_reset",
		"otp_enabled", "otp_disabled", "otp_disabled_by_administrator", "otp_lockout", "recovery_code_used",
		"recovery_codes_created", "recovery_codes_removed",
		"recovery_codes_removed_by_administrator", "recovery_codes_lockout", "recovery_codes_replaced", "account_deleted", "account_deleted_by_administrator",
	}, ids)
}

func TestOTPLockout_AdviceAfterTheWarning(t *testing.T) {
	for lang, advice := range map[string]string{
		"en":      "Sign in with another of your sign-in methods, if you have one, or a recovery code. Change your password in your account settings. Then open Two-factor authentication, remove the disabled authenticator app and set up a new one.",
		"ar":      "يرجى تسجيل الدخول بطريقة أخرى من طرق تسجيل الدخول لديك، إن وجدت، أو باستخدام رمز استرداد. يرجى تغيير كلمة المرور في إعدادات حسابك. بعد ذلك، يرجى فتح صفحة المصادقة الثنائية وإزالة تطبيق المصادقة المعطل ثم إعداد تطبيق جديد.",
		"de":      "Melden Sie sich mit einer anderen Anmeldemethode an, sofern Sie eine haben, oder mit einem Wiederherstellungscode. Ändern Sie Ihr Passwort in Ihren Kontoeinstellungen. Öffnen Sie dann „Zwei-Faktor-Authentifizierung“, entfernen Sie die deaktivierte Authenticator-App und richten Sie eine neue ein.",
		"es":      "Inicia sesión con otro de tus métodos de inicio de sesión, si tienes alguno, o con un código de recuperación. Cambia tu contraseña en la configuración de tu cuenta. Después, abre Autenticación de dos factores, elimina la aplicación de autenticación bloqueada y configura una nueva.", //nolint:misspell // "factores" is Spanish
		"fr":      "Connectez-vous avec une autre méthode de connexion si vous en avez une, ou avec un code de récupération. Changez votre mot de passe dans les paramètres de votre compte. Ouvrez ensuite « Authentification à deux facteurs », supprimez l’application d’authentification bloquée et configurez-en une nouvelle.",
		"hi":      "अगर आपके पास लॉग इन करने का कोई दूसरा तरीका है, तो उससे लॉग इन करें या किसी रिकवरी कोड का इस्तेमाल करें। खाता सेटिंग में अपना पासवर्ड बदलें। फिर टू-फ़ैक्टर ऑथेंटिकेशन खोलें, बंद किए गए ऑथेंटिकेटर ऐप को हटाएं और नया ऐप सेट अप करें।",
		"id":      "Masuk dengan metode masuk lain jika Anda memilikinya, atau dengan kode pemulihan. Ubah kata sandi Anda di pengaturan akun. Lalu buka Autentikasi dua faktor, hapus aplikasi autentikator yang dinonaktifkan dan siapkan yang baru.",
		"it":      "Accedi con un altro metodo di accesso, se ne hai uno, o con un codice di recupero. Cambia la password nelle impostazioni del tuo account. Poi apri Autenticazione a due fattori, rimuovi l'app di autenticazione bloccata e configurane una nuova.",
		"ja":      "他のログイン方法がある場合はその方法でログインするか、リカバリーコードを使ってログインしてください。アカウント設定でパスワードを変更してください。次に「二要素認証」を開き、無効になった認証アプリを削除してから、新しい認証アプリを設定してください。",
		"ko":      "다른 로그인 방법이 있다면 그 방법으로 로그인하거나 복구 코드로 로그인하세요. 계정 설정에서 비밀번호를 변경하세요. 그런 다음 2단계 인증을 열고 사용 중지된 인증 앱을 삭제한 후 새 인증 앱을 설정하세요.",
		"pl":      "Zaloguj się inną dostępną Ci metodą, jeśli ją masz, lub użyj kodu odzyskiwania. Zmień hasło w ustawieniach konta. Następnie otwórz stronę „Uwierzytelnianie dwuskładnikowe”, usuń wyłączoną aplikację uwierzytelniającą i skonfiguruj nową.",
		"pt-BR":   "Entre com outro método de acesso, se tiver um, ou com um código de recuperação. Altere a sua senha nas configurações da sua conta. Depois, abra Autenticação de dois fatores, remova o aplicativo autenticador desativado e configure um novo.",
		"ru":      "Войдите другим способом, если он у вас есть, или используйте код восстановления. Смените пароль в настройках аккаунта. Затем откройте раздел «Двухфакторная аутентификация», удалите отключенное приложение-аутентификатор и подключите новое.",
		"sw":      "Ingia kwa njia nyingine ya kuingia ikiwa unayo, au utumie msimbo wa kurejesha akaunti. Badilisha nenosiri lako katika mipangilio ya akaunti yako. Kisha fungua Uthibitishaji wa hatua mbili, ondoa programu ya uthibitishaji iliyozimwa na uweke mpya.",
		"zh-Hans": "如果您还有其他登录方式，请使用其他方式登录，也可以使用恢复代码登录。请在账户设置中更改密码。然后打开“双因素认证”，移除已停用的身份验证器应用，再设置一个新的身份验证器应用。",
	} {
		_, body := renderedIn(t, OTPLockout, lang, testValues)
		assert.Contains(t, body, advice, lang)
	}
}

// The other languages check this sentence in their recipient-language render tests.
// The notice must leave open who removed the app.
func TestOTPDisabled_DoesNotAssumeWhoRemovedTheApp(t *testing.T) {
	for lang, sentence := range map[string]string{
		"en":    "The authenticator app was removed from your Acme Portal account.",
		"pt-BR": "O aplicativo autenticador foi removido da sua conta Acme Portal.",
	} {
		_, body := renderedIn(t, OTPDisabled, lang, testValues)
		assert.Contains(t, body, sentence)
	}
}

func TestRecoveryCodes_ExplainWhenToGetANewSet(t *testing.T) {
	_, created := renderedIn(t, RecoveryCodesCreated, "en", testValues)
	assert.Contains(t, created, "Get a new set of recovery codes to invalidate the old ones.")
	_, locked := renderedIn(t, RecoveryCodesLockout, "en", testValues)
	assert.Contains(t, locked, "To use recovery codes again, get a new set in your account settings.")
}
