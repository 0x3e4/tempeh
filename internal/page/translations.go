package page

import (
	"sort"
	"strconv"
	"strings"
)

// builtin are tempeh's own translations of the default texts, by language
// tag. English is Defaults().Texts.
var builtin = map[string]Texts{
	"de": {
		Title:          "Browser wird geprüft",
		Message:        "Diese Seite prüft, ob ein Browser sie besucht. Das dauert einen Moment, danach lädt die Seite von selbst.",
		NoScript:       "Diese Prüfung braucht JavaScript. Schalten Sie es ein und laden Sie die Seite neu.",
		NoCookies:      "Ihr Browser hat das Cookie dieser Prüfung nicht behalten. Erlauben Sie Cookies für diese Seite und laden Sie sie neu.",
		Failed:         "Dieser Browser konnte nicht bestätigt werden. Laden Sie die Seite neu, um es noch einmal zu versuchen.",
		Unreachable:    "Die Prüfung hat die Seite nicht erreicht. Laden Sie die Seite neu, um es noch einmal zu versuchen.",
		BlockedTitle:   "Anfrage blockiert",
		BlockedMessage: "Diese Seite hat die Anfrage nicht angenommen. Wenn Sie das für einen Fehler halten, wenden Sie sich an die Seite und nennen Sie die Referenz unten.",
		Reference:      "Referenz",
	},
	"es": {
		Title:          "Comprobando tu navegador",
		Message:        "Este sitio comprueba que lo visita un navegador. Tarda un momento y luego la página se carga sola.",
		NoScript:       "Esta comprobación necesita JavaScript. Actívalo y vuelve a cargar la página.",
		NoCookies:      "Tu navegador no guardó la cookie de esta comprobación. Permite las cookies para este sitio y vuelve a cargar la página.",
		Failed:         "No se pudo verificar este navegador. Vuelve a cargar la página para intentarlo de nuevo.",
		Unreachable:    "La comprobación no pudo conectar con el sitio. Vuelve a cargar la página para intentarlo de nuevo.",
		BlockedTitle:   "Solicitud bloqueada",
		BlockedMessage: "Este sitio no aceptó la solicitud. Si crees que es un error, ponte en contacto con el sitio e indica la referencia de abajo.",
		Reference:      "Referencia",
	},
	"fr": {
		Title:          "Vérification de votre navigateur",
		Message:        "Ce site vérifie qu'un navigateur le consulte. Cela prend un instant, puis la page se charge d'elle-même.",
		NoScript:       "Cette vérification nécessite JavaScript. Activez-le, puis rechargez la page.",
		NoCookies:      "Votre navigateur n'a pas conservé le cookie de cette vérification. Autorisez les cookies pour ce site, puis rechargez la page.",
		Failed:         "Ce navigateur n'a pas pu être vérifié. Rechargez la page pour réessayer.",
		Unreachable:    "La vérification n'a pas pu joindre le site. Rechargez la page pour réessayer.",
		BlockedTitle:   "Requête bloquée",
		BlockedMessage: "Ce site n'a pas accepté la requête. Si vous pensez qu'il s'agit d'une erreur, contactez le site en indiquant la référence ci-dessous.",
		Reference:      "Référence",
	},
	"it": {
		Title:          "Verifica del browser",
		Message:        "Questo sito verifica che a visitarlo sia un browser. Ci vuole un momento, poi la pagina si carica da sola.",
		NoScript:       "Questa verifica richiede JavaScript. Attivalo e ricarica la pagina.",
		NoCookies:      "Il tuo browser non ha conservato il cookie di questa verifica. Consenti i cookie per questo sito, poi ricarica la pagina.",
		Failed:         "Non è stato possibile verificare questo browser. Ricarica la pagina per riprovare.",
		Unreachable:    "La verifica non è riuscita a raggiungere il sito. Ricarica la pagina per riprovare.",
		BlockedTitle:   "Richiesta bloccata",
		BlockedMessage: "Questo sito non ha accettato la richiesta. Se pensi che sia un errore, contatta il sito indicando il riferimento qui sotto.",
		Reference:      "Riferimento",
	},
	"ja": {
		Title:          "ブラウザを確認しています",
		Message:        "このサイトは、ブラウザからのアクセスであることを確認しています。少しお待ちください。確認が終わるとページが自動的に読み込まれます。",
		NoScript:       "この確認には JavaScript が必要です。JavaScript を有効にして、ページを再読み込みしてください。",
		NoCookies:      "この確認で設定した Cookie がブラウザに保存されませんでした。このサイトの Cookie を許可して、ページを再読み込みしてください。",
		Failed:         "このブラウザを確認できませんでした。ページを再読み込みして、もう一度お試しください。",
		Unreachable:    "確認のためにサイトに接続できませんでした。ページを再読み込みして、もう一度お試しください。",
		BlockedTitle:   "リクエストがブロックされました",
		BlockedMessage: "このサイトはリクエストを受け付けませんでした。誤りだと思われる場合は、下記の参照番号を添えてサイトにお問い合わせください。",
		Reference:      "参照番号",
	},
	"nl": {
		Title:          "Je browser wordt gecontroleerd",
		Message:        "Deze site controleert of er een browser op bezoek is. Dat duurt even, daarna laadt de pagina vanzelf.",
		NoScript:       "Voor deze controle is JavaScript nodig. Zet het aan en laad de pagina opnieuw.",
		NoCookies:      "Je browser heeft de cookie van deze controle niet bewaard. Sta cookies toe voor deze site en laad de pagina opnieuw.",
		Failed:         "Deze browser kon niet worden gecontroleerd. Laad de pagina opnieuw om het nog eens te proberen.",
		Unreachable:    "De controle kon de site niet bereiken. Laad de pagina opnieuw om het nog eens te proberen.",
		BlockedTitle:   "Verzoek geblokkeerd",
		BlockedMessage: "Deze site heeft het verzoek niet geaccepteerd. Denk je dat dit een vergissing is, neem dan contact op met de site en vermeld de referentie hieronder.",
		Reference:      "Referentie",
	},
	"pl": {
		Title:          "Sprawdzanie przeglądarki",
		Message:        "Ta strona sprawdza, czy odwiedza ją przeglądarka. To potrwa chwilę, potem strona załaduje się sama.",
		NoScript:       "To sprawdzenie wymaga JavaScriptu. Włącz go i odśwież stronę.",
		NoCookies:      "Twoja przeglądarka nie zachowała pliku cookie tego sprawdzenia. Zezwól na pliki cookie dla tej strony i odśwież ją.",
		Failed:         "Nie udało się zweryfikować tej przeglądarki. Odśwież stronę, aby spróbować ponownie.",
		Unreachable:    "Sprawdzenie nie mogło połączyć się ze stroną. Odśwież stronę, aby spróbować ponownie.",
		BlockedTitle:   "Żądanie zablokowane",
		BlockedMessage: "Ta strona nie przyjęła żądania. Jeśli uważasz, że to pomyłka, skontaktuj się ze stroną i podaj poniższy numer referencyjny.",
		Reference:      "Numer referencyjny",
	},
	"pt": {
		Title:          "Verificação do navegador",
		Message:        "Este site verifica se é um navegador que o visita. Demora um momento e depois a página carrega sozinha.",
		NoScript:       "Esta verificação precisa de JavaScript. Ative-o e recarregue a página.",
		NoCookies:      "O navegador não guardou o cookie desta verificação. Permita cookies para este site e recarregue a página.",
		Failed:         "Não foi possível verificar este navegador. Recarregue a página para tentar novamente.",
		Unreachable:    "A verificação não conseguiu chegar ao site. Recarregue a página para tentar novamente.",
		BlockedTitle:   "Pedido bloqueado",
		BlockedMessage: "Este site não aceitou o pedido. Se achar que é um erro, fale com o site e indique a referência abaixo.",
		Reference:      "Referência",
	},
	"sv": {
		Title:          "Din webbläsare kontrolleras",
		Message:        "Den här webbplatsen kontrollerar att det är en webbläsare som besöker den. Det tar en kort stund, sedan laddas sidan av sig själv.",
		NoScript:       "Den här kontrollen kräver JavaScript. Aktivera det och ladda om sidan.",
		NoCookies:      "Din webbläsare sparade inte kakan som den här kontrollen sätter. Tillåt kakor för den här webbplatsen och ladda sedan om sidan.",
		Failed:         "Webbläsaren kunde inte verifieras. Ladda om sidan för att försöka igen.",
		Unreachable:    "Kontrollen kunde inte nå webbplatsen. Ladda om sidan för att försöka igen.",
		BlockedTitle:   "Begäran blockerad",
		BlockedMessage: "Webbplatsen tog inte emot begäran. Om du tror att det är ett misstag, kontakta webbplatsen och ange referensen nedan.",
		Reference:      "Referens",
	},
	"zh-Hans": {
		Title:          "正在检查您的浏览器",
		Message:        "本网站正在确认访问者使用的是浏览器。请稍候，页面随后会自动加载。",
		NoScript:       "此检查需要 JavaScript。请启用 JavaScript 后重新加载页面。",
		NoCookies:      "您的浏览器没有保存此检查设置的 Cookie。请允许本网站使用 Cookie，然后重新加载页面。",
		Failed:         "无法验证此浏览器。请重新加载页面后重试。",
		Unreachable:    "检查时无法连接到网站。请重新加载页面后重试。",
		BlockedTitle:   "请求已被拦截",
		BlockedMessage: "本网站未接受此请求。如果您认为这是误判，请联系网站并提供下方的参考编号。",
		Reference:      "参考编号",
	},
}

// Languages lists the languages tempeh has its own texts in.
func Languages() []string {
	out := []string{"en"}
	for tag := range builtin {
		out = append(out, tag)
	}
	sort.Strings(out)
	return out
}

// fields lists a Texts' fields, for merging translations field by field.
func (x *Texts) fields() []*string {
	return []*string{&x.Title, &x.Message, &x.NoScript, &x.NoCookies, &x.Failed, &x.Unreachable,
		&x.BlockedTitle, &x.BlockedMessage, &x.Reference}
}

// localize prepares the theme in every language it has texts for: tempeh's
// own and those under translations. A text is taken from translations, else
// from tempeh's translation if the theme left it at its default, else as
// the theme has it.
func (t *Theme) localize() {
	t.langs = nil
	if !t.Translate {
		return
	}
	tags := map[string]string{"en": "en"} // lowercased → as written
	for tag := range builtin {
		tags[strings.ToLower(tag)] = tag
	}
	for tag := range t.Translations {
		tags[strings.ToLower(tag)] = tag
	}
	def := Defaults().Texts
	defs := def.fields()
	t.langs = make(map[string]*Theme, len(tags))
	for key, tag := range tags {
		var own Texts
		switch b, ok := builtin[tag]; {
		case ok:
			own = b
		case key == "en":
			own = def
		default:
			_, own = t.translation(key)
		}
		user := Texts{}
		for k, v := range t.Translations {
			if strings.EqualFold(k, tag) {
				user = v
			}
		}
		l := *t
		l.Lang = tag
		out, mine, theirs, users := l.Texts.fields(), own.fields(), defs, user.fields()
		for i, f := range out {
			switch {
			case *users[i] != "":
				*f = *users[i]
			case *f == *theirs[i] && *mine[i] != "":
				*f = *mine[i]
			}
		}
		l.langs = nil
		t.langs[key] = &l
	}
}

// translation finds tempeh's own translation for a language that only has
// texts under translations ("pt-BR" gets "pt" for the fields it leaves out).
func (t *Theme) translation(key string) (string, Texts) {
	base, _, _ := strings.Cut(key, "-")
	if base == "zh" {
		return "", Texts{}
	}
	if b, ok := builtin[base]; ok {
		return base, b
	}
	if base == "en" {
		return "en", Defaults().Texts
	}
	return "", Texts{}
}

// In returns the theme in the first language of an Accept-Language header
// it has texts for, or t itself.
func (t *Theme) In(accept string) *Theme {
	if len(t.langs) == 0 {
		return t
	}
	for _, tag := range preferred(accept) {
		if l := t.langs[tag]; l != nil {
			return l
		}
		base, rest, _ := strings.Cut(tag, "-")
		if base == "zh" {
			// Simplified Chinese only for the regions that write it; a
			// reader of traditional characters gets the next choice.
			switch rest {
			case "", "cn", "sg", "hans", "hans-cn", "hans-sg", "my":
				if l := t.langs["zh-hans"]; l != nil {
					return l
				}
			}
			continue
		}
		if l := t.langs[base]; l != nil {
			return l
		}
	}
	return t
}

// preferred returns the lowercased language tags of an Accept-Language
// header, most preferred first, without those with q=0 and the wildcard.
func preferred(accept string) []string {
	type choice struct {
		tag string
		q   float64
	}
	var out []choice
	for i, part := range strings.Split(accept, ",") {
		if i >= 20 {
			break
		}
		tag, params, _ := strings.Cut(strings.TrimSpace(part), ";")
		tag = strings.ToLower(strings.TrimSpace(tag))
		q := 1.0
		for _, p := range strings.Split(params, ";") {
			if v, ok := strings.CutPrefix(strings.TrimSpace(p), "q="); ok {
				if f, err := strconv.ParseFloat(v, 64); err == nil {
					q = f
				}
			}
		}
		if tag == "" || tag == "*" || q <= 0 || len(tag) > 35 {
			continue
		}
		out = append(out, choice{tag, q})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].q > out[j].q })
	tags := make([]string, len(out))
	for i, c := range out {
		tags[i] = c.tag
	}
	return tags
}
