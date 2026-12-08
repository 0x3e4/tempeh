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
		ContactTitle:   "Brauchen Sie Hilfe?",
		ContactMessage: "Schreiben oder rufen Sie uns an und nennen Sie die Referenz auf dieser Seite, damit wir Ihre Anfrage finden.",

		NotFoundTitle:      "Seite nicht gefunden",
		NotFoundMessage:    "Unter dieser Adresse gibt es keine Seite. Prüfen Sie die Adresse auf Tippfehler oder beginnen Sie auf der Startseite.",
		DeniedTitle:        "Zugriff verweigert",
		DeniedMessage:      "Sie haben keinen Zugriff auf diese Seite. Wenn Sie meinen, dass Sie ihn haben sollten, wenden Sie sich an die Seite und nennen Sie die Referenz unten.",
		UnavailableTitle:   "Seite nicht erreichbar",
		UnavailableMessage: "Die Seite ist gerade nicht erreichbar. Versuchen Sie es in ein paar Minuten noch einmal.",
		ServerErrorTitle:   "Etwas ist schiefgelaufen",
		ServerErrorMessage: "Auf der Seite ist ein Fehler aufgetreten, sie konnte nicht angezeigt werden. Versuchen Sie es gleich noch einmal. Wenn es wieder passiert, wenden Sie sich an die Seite und nennen Sie die Referenz unten.",
		ErrorTitle:         "Anfrage nicht möglich",
		ErrorMessage:       "Die Seite konnte diese Anfrage nicht bearbeiten. Gehen Sie zurück und versuchen Sie es noch einmal, oder beginnen Sie auf der Startseite.",
		Home:               "Zur Startseite",

		ShareTitle:       "Ein Bericht wurde mit Ihnen geteilt",
		ShareMessage:     "Er erklärt, was diese Seite mit Anfragen getan hat und warum. Öffnen Sie ihn, wenn Sie ihn lesen möchten: Der Link funktioniert womöglich nur einmal.",
		ShareButton:      "Bericht öffnen",
		ShareGoneTitle:   "Dieser Link ist nicht mehr gültig",
		ShareGoneMessage: "Er ist abgelaufen, wurde so oft geöffnet wie erlaubt oder wurde zurückgezogen. Bitten Sie die Person, die ihn geschickt hat, um einen neuen.",

		RoomTitle:    "Sie sind in der Warteschlange",
		RoomMessage:  "Gerade möchten sehr viele Menschen diese Seite besuchen. Damit sie für alle funktioniert, kommen Besucher nacheinander herein. Lassen Sie diese Seite offen: Sie aktualisiert sich selbst und bringt Sie weiter, sobald Sie an der Reihe sind.",
		RoomAhead:    "{n} vor Ihnen.",
		RoomNext:     "Sie sind als Nächstes dran.",
		RoomWait:     "Etwa {minutes} Min. Wartezeit.",
		RoomLot:      "Gerade möchten mehr Menschen diese Seite besuchen, als sie auf einmal aufnehmen kann. Die Plätze werden verlost: Wer wartet, hat bei jedem frei werdenden Platz dieselbe Chance, egal wann er kam. Lassen Sie diese Seite offen: Sie lädt sich selbst neu und bringt Sie weiter, wenn Sie gezogen werden.",
		RoomDrawing:  "{n} warten mit Ihnen.",
		RoomPrequeue: "Diese Seite öffnet zu einer festen Zeit, und Sie stehen dafür in der Warteschlange. Sobald sie öffnet, kommen die Besucher nacheinander herein, in der Reihenfolge, in der sie kamen. Lassen Sie diese Seite offen: Sie lädt sich selbst neu und bringt Sie weiter, wenn Sie an der Reihe sind.",
		RoomShuffle:  "Diese Seite öffnet zu einer festen Zeit. Wer vorher kommt, wartet hier, und beim Öffnen wird die Reihenfolge aller Wartenden ausgelost: Früher zu kommen bringt keinen Vorsprung. Lassen Sie diese Seite offen: Sie lädt sich selbst neu und bringt Sie weiter, wenn Sie an der Reihe sind.",
		RoomOpens:    "Öffnet in etwa {minutes} Min.",
		FullTitle:    "Gerade voll",
		FullMessage:  "Zu viele Menschen besuchen diese Seite gleichzeitig, und sie nimmt gerade niemanden mehr auf. Bitte kommen Sie in ein paar Minuten wieder.",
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
		ContactTitle:   "¿Necesitas ayuda?",
		ContactMessage: "Ponte en contacto con nosotros e indica la referencia de esta página para que podamos encontrar tu solicitud.",

		NotFoundTitle:      "Página no encontrada",
		NotFoundMessage:    "No hay ninguna página en esta dirección. Comprueba que esté bien escrita o empieza de nuevo desde la página de inicio.",
		DeniedTitle:        "Acceso denegado",
		DeniedMessage:      "No tienes acceso a esta página. Si crees que deberías tenerlo, ponte en contacto con el sitio e indica la referencia de abajo.",
		UnavailableTitle:   "Sitio no disponible",
		UnavailableMessage: "No se puede acceder al sitio en este momento. Vuelve a intentarlo dentro de unos minutos.",
		ServerErrorTitle:   "Algo ha salido mal",
		ServerErrorMessage: "El sitio ha tenido un error y no ha podido mostrar esta página. Vuelve a intentarlo en un momento. Si sigue ocurriendo, ponte en contacto con el sitio e indica la referencia de abajo.",
		ErrorTitle:         "No se pudo procesar la solicitud",
		ErrorMessage:       "El sitio no ha podido procesar esta solicitud. Vuelve atrás e inténtalo de nuevo, o empieza desde la página de inicio.",
		Home:               "Ir a la página de inicio",

		ShareTitle:       "Se ha compartido un informe contigo",
		ShareMessage:     "Explica qué hizo este sitio con unas solicitudes y por qué. Ábrelo cuando vayas a leerlo: puede que el enlace funcione solo una vez.",
		ShareButton:      "Abrir el informe",
		ShareGoneTitle:   "Este enlace ya no es válido",
		ShareGoneMessage: "Ha caducado, se ha abierto tantas veces como permite o se ha retirado. Pide uno nuevo a quien te lo envió.",

		RoomTitle:    "Estás en la cola",
		RoomMessage:  "Ahora mismo mucha gente quiere visitar este sitio. Para que funcione para todos, los visitantes entran uno tras otro. Deja esta página abierta: se actualiza sola y te lleva adelante cuando sea tu turno.",
		RoomAhead:    "{n} por delante de ti.",
		RoomNext:     "Eres el siguiente.",
		RoomWait:     "Unos {minutes} min de espera.",
		RoomLot:      "Ahora mismo hay más personas queriendo visitar este sitio de las que puede atender a la vez. Las plazas se sortean: todos los que esperan tienen la misma oportunidad con cada plaza que se libera, sin importar cuándo llegaron. Mantén esta página abierta: se actualiza sola y te lleva adelante cuando salgas elegido.",
		RoomDrawing:  "{n} esperando contigo.",
		RoomPrequeue: "Este sitio abre a una hora fijada y estás en la cola para entrar. Cuando abra, los visitantes entrarán uno tras otro, en el orden en que llegaron. Mantén esta página abierta: se actualiza sola y te lleva adelante cuando sea tu turno.",
		RoomShuffle:  "Este sitio abre a una hora fijada. Quienes llegan antes esperan aquí y, cuando abra, su orden se sorteará: llegar antes no da ventaja. Mantén esta página abierta: se actualiza sola y te lleva adelante cuando sea tu turno.",
		RoomOpens:    "Abre en unos {minutes} min.",
		FullTitle:    "Completo en este momento",
		FullMessage:  "Demasiadas personas visitan este sitio al mismo tiempo y ahora no admite a más. Vuelve dentro de unos minutos.",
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
		ContactTitle:   "Besoin d'aide ?",
		ContactMessage: "Contactez-nous en indiquant la référence de cette page, pour que nous puissions retrouver votre requête.",

		NotFoundTitle:      "Page introuvable",
		NotFoundMessage:    "Il n'y a aucune page à cette adresse. Vérifiez qu'elle ne contient pas de faute de frappe, ou repartez de la page d'accueil.",
		DeniedTitle:        "Accès refusé",
		DeniedMessage:      "Vous n'avez pas accès à cette page. Si vous pensez que c'est une erreur, contactez le site en indiquant la référence ci-dessous.",
		UnavailableTitle:   "Site indisponible",
		UnavailableMessage: "Le site est injoignable pour le moment. Réessayez dans quelques minutes.",
		ServerErrorTitle:   "Une erreur s'est produite",
		ServerErrorMessage: "Le site a rencontré une erreur et n'a pas pu afficher cette page. Réessayez dans un instant. Si le problème persiste, contactez le site en indiquant la référence ci-dessous.",
		ErrorTitle:         "Requête impossible",
		ErrorMessage:       "Le site n'a pas pu traiter cette requête. Revenez en arrière et réessayez, ou repartez de la page d'accueil.",
		Home:               "Aller à la page d'accueil",

		ShareTitle:       "Un rapport a été partagé avec vous",
		ShareMessage:     "Il explique ce que ce site a fait de certaines requêtes et pourquoi. Ouvrez-le quand vous êtes prêt à le lire : le lien ne fonctionne peut-être qu'une fois.",
		ShareButton:      "Ouvrir le rapport",
		ShareGoneTitle:   "Ce lien n'est plus valide",
		ShareGoneMessage: "Il a expiré, a été ouvert autant de fois que permis ou a été retiré. Demandez-en un nouveau à la personne qui vous l'a envoyé.",

		RoomTitle:    "Vous êtes dans la file d'attente",
		RoomMessage:  "Beaucoup de personnes veulent visiter ce site en ce moment. Pour qu'il fonctionne pour tous, les visiteurs entrent les uns après les autres. Laissez cette page ouverte : elle se met à jour toute seule et vous fait entrer quand c'est votre tour.",
		RoomAhead:    "{n} avant vous.",
		RoomNext:     "Vous êtes le prochain.",
		RoomWait:     "Environ {minutes} min d'attente.",
		RoomLot:      "Plus de personnes veulent visiter ce site en ce moment qu'il ne peut en accueillir à la fois. Les places sont tirées au sort : chaque personne qui attend a la même chance pour chaque place qui se libère, quel que soit le moment de son arrivée. Gardez cette page ouverte : elle se rafraîchit d'elle-même et vous emmène dès que vous êtes tiré au sort.",
		RoomDrawing:  "{n} attendent avec vous.",
		RoomPrequeue: "Ce site ouvre à une heure fixée, et vous êtes dans la file pour y entrer. À l'ouverture, les visiteurs entrent l'un après l'autre, dans l'ordre de leur arrivée. Gardez cette page ouverte : elle se rafraîchit d'elle-même et vous emmène quand c'est votre tour.",
		RoomShuffle:  "Ce site ouvre à une heure fixée. Ceux qui arrivent avant attendent ici, et à l'ouverture leur ordre est tiré au sort : arriver plus tôt ne donne aucune avance. Gardez cette page ouverte : elle se rafraîchit d'elle-même et vous emmène quand c'est votre tour.",
		RoomOpens:    "Ouverture dans environ {minutes} min.",
		FullTitle:    "Complet pour le moment",
		FullMessage:  "Trop de personnes visitent ce site en même temps et il n'en accepte plus pour l'instant. Revenez dans quelques minutes.",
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
		ContactTitle:   "Serve aiuto?",
		ContactMessage: "Contattaci indicando il riferimento in questa pagina, così possiamo trovare la tua richiesta.",

		NotFoundTitle:      "Pagina non trovata",
		NotFoundMessage:    "A questo indirizzo non c'è nessuna pagina. Controlla che sia scritto correttamente o ricomincia dalla pagina iniziale.",
		DeniedTitle:        "Accesso negato",
		DeniedMessage:      "Non hai accesso a questa pagina. Se pensi di doverlo avere, contatta il sito indicando il riferimento qui sotto.",
		UnavailableTitle:   "Sito non disponibile",
		UnavailableMessage: "Al momento il sito non è raggiungibile. Riprova tra qualche minuto.",
		ServerErrorTitle:   "Qualcosa è andato storto",
		ServerErrorMessage: "Il sito ha riscontrato un errore e non ha potuto mostrare questa pagina. Riprova tra un momento. Se succede ancora, contatta il sito indicando il riferimento qui sotto.",
		ErrorTitle:         "Richiesta non possibile",
		ErrorMessage:       "Il sito non è riuscito a gestire questa richiesta. Torna indietro e riprova, oppure ricomincia dalla pagina iniziale.",
		Home:               "Vai alla pagina iniziale",

		ShareTitle:       "Ti è stato condiviso un rapporto",
		ShareMessage:     "Spiega cosa ha fatto questo sito con alcune richieste e perché. Aprilo quando sei pronto a leggerlo: il link potrebbe funzionare una sola volta.",
		ShareButton:      "Apri il rapporto",
		ShareGoneTitle:   "Questo link non è più valido",
		ShareGoneMessage: "È scaduto, è stato aperto tutte le volte consentite o è stato ritirato. Chiedine uno nuovo a chi te l'ha inviato.",

		RoomTitle:    "Sei in coda",
		RoomMessage:  "In questo momento molte persone vogliono visitare questo sito. Perché funzioni per tutti, i visitatori entrano uno dopo l'altro. Tieni aperta questa pagina: si aggiorna da sola e ti fa entrare quando è il tuo turno.",
		RoomAhead:    "{n} prima di te.",
		RoomNext:     "Sei il prossimo.",
		RoomWait:     "Circa {minutes} min di attesa.",
		RoomLot:      "In questo momento più persone vogliono visitare questo sito di quante ne possa accogliere insieme. I posti vengono sorteggiati: chi aspetta ha la stessa probabilità per ogni posto che si libera, indipendentemente da quando è arrivato. Tieni aperta questa pagina: si aggiorna da sola e ti porta avanti quando vieni estratto.",
		RoomDrawing:  "{n} in attesa con te.",
		RoomPrequeue: "Questo sito apre a un'ora stabilita e sei in coda per entrare. All'apertura, i visitatori entrano uno dopo l'altro, nell'ordine in cui sono arrivati. Tieni aperta questa pagina: si aggiorna da sola e ti porta avanti quando è il tuo turno.",
		RoomShuffle:  "Questo sito apre a un'ora stabilita. Chi arriva prima aspetta qui e, all'apertura, il loro ordine viene sorteggiato: arrivare prima non dà alcun vantaggio. Tieni aperta questa pagina: si aggiorna da sola e ti porta avanti quando è il tuo turno.",
		RoomOpens:    "Apre tra circa {minutes} min.",
		FullTitle:    "Pieno al momento",
		FullMessage:  "Troppe persone visitano questo sito contemporaneamente e al momento non ne accetta altre. Torna tra qualche minuto.",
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
		ContactTitle:   "お困りですか？",
		ContactMessage: "このページの参照番号を添えてお問い合わせください。リクエストを確認いたします。",

		NotFoundTitle:      "ページが見つかりません",
		NotFoundMessage:    "このアドレスにはページがありません。アドレスに誤りがないか確認するか、トップページからやり直してください。",
		DeniedTitle:        "アクセスが拒否されました",
		DeniedMessage:      "このページへのアクセス権がありません。誤りだと思われる場合は、下記の参照番号を添えてサイトにお問い合わせください。",
		UnavailableTitle:   "サイトに接続できません",
		UnavailableMessage: "現在このサイトに接続できません。数分後にもう一度お試しください。",
		ServerErrorTitle:   "エラーが発生しました",
		ServerErrorMessage: "サイトでエラーが発生したため、このページを表示できませんでした。しばらくしてからもう一度お試しください。問題が続く場合は、下記の参照番号を添えてサイトにお問い合わせください。",
		ErrorTitle:         "リクエストを処理できません",
		ErrorMessage:       "サイトはこのリクエストを処理できませんでした。前のページに戻ってもう一度お試しいただくか、トップページからやり直してください。",
		Home:               "トップページへ",

		ShareTitle:       "レポートが共有されました",
		ShareMessage:     "このサイトがリクエストをどう扱ったか、その理由を説明します。読む準備ができたら開いてください。リンクは一度しか使えない場合があります。",
		ShareButton:      "レポートを開く",
		ShareGoneTitle:   "このリンクは無効です",
		ShareGoneMessage: "有効期限が切れたか、許可された回数だけ開かれたか、取り消されました。送ってくれた人に新しいリンクを依頼してください。",

		RoomTitle:    "順番待ちの列に並んでいます",
		RoomMessage:  "現在、多くの方がこのサイトにアクセスしています。すべての方が快適に利用できるよう、順番にご案内しています。このページを開いたままにしてください。自動で更新され、順番が来ると先に進みます。",
		RoomAhead:    "あなたの前に{n}人います。",
		RoomNext:     "次はあなたの番です。",
		RoomWait:     "待ち時間は約{minutes}分です。",
		RoomLot:      "現在、このサイトが一度に受け入れられる以上の人が訪れようとしています。空いた枠は抽選で決まります。いつ来たかに関係なく、待っている全員に同じ確率があります。このページを開いたままにしてください。自動で更新され、当選すると先へ進みます。",
		RoomDrawing:  "あなたのほかに{n}人が待っています。",
		RoomPrequeue: "このサイトは決まった時刻に開きます。あなたはその順番待ちの列に並んでいます。開いたら、来た順に一人ずつ入場します。このページを開いたままにしてください。自動で更新され、順番が来ると先へ進みます。",
		RoomShuffle:  "このサイトは決まった時刻に開きます。それまでに来た人はここで待ち、開いたときに全員の順番が抽選で決まります。早く来ても有利にはなりません。このページを開いたままにしてください。自動で更新され、順番が来ると先へ進みます。",
		RoomOpens:    "約{minutes}分後に開きます。",
		FullTitle:    "ただいま満員です",
		FullMessage:  "このサイトには同時に多くの人が訪れており、現在これ以上受け付けていません。数分後にもう一度お越しください。",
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
		ContactTitle:   "Hulp nodig?",
		ContactMessage: "Neem contact met ons op en vermeld de referentie op deze pagina, zodat we je verzoek kunnen vinden.",

		NotFoundTitle:      "Pagina niet gevonden",
		NotFoundMessage:    "Op dit adres staat geen pagina. Controleer het adres op typefouten of begin opnieuw op de startpagina.",
		DeniedTitle:        "Geen toegang",
		DeniedMessage:      "Je hebt geen toegang tot deze pagina. Denk je dat dat wel zou moeten, neem dan contact op met de site en vermeld de referentie hieronder.",
		UnavailableTitle:   "Site niet bereikbaar",
		UnavailableMessage: "De site is op dit moment niet bereikbaar. Probeer het over een paar minuten opnieuw.",
		ServerErrorTitle:   "Er ging iets mis",
		ServerErrorMessage: "Er is een fout opgetreden op de site, waardoor deze pagina niet kon worden getoond. Probeer het zo opnieuw. Blijft het gebeuren, neem dan contact op met de site en vermeld de referentie hieronder.",
		ErrorTitle:         "Verzoek niet mogelijk",
		ErrorMessage:       "De site kon dit verzoek niet verwerken. Ga terug en probeer het opnieuw, of begin opnieuw op de startpagina.",
		Home:               "Naar de startpagina",

		ShareTitle:       "Er is een rapport met je gedeeld",
		ShareMessage:     "Het legt uit wat deze site met verzoeken heeft gedaan en waarom. Open het wanneer je het wilt lezen: de link werkt misschien maar één keer.",
		ShareButton:      "Rapport openen",
		ShareGoneTitle:   "Deze link is niet meer geldig",
		ShareGoneMessage: "Hij is verlopen, zo vaak geopend als toegestaan of ingetrokken. Vraag de afzender om een nieuwe.",

		RoomTitle:    "U staat in de wachtrij",
		RoomMessage:  "Op dit moment willen veel mensen deze site bezoeken. Om hem voor iedereen werkend te houden, komen bezoekers een voor een binnen. Houd deze pagina open: hij ververst zichzelf en laat u door zodra u aan de beurt bent.",
		RoomAhead:    "{n} voor u.",
		RoomNext:     "U bent de volgende.",
		RoomWait:     "Ongeveer {minutes} min wachten.",
		RoomLot:      "Er willen nu meer mensen deze site bezoeken dan hij tegelijk aankan. Plaatsen worden verloot: iedereen die wacht heeft bij elke plaats die vrijkomt dezelfde kans, ongeacht wanneer hij kwam. Houd deze pagina open: hij ververst zichzelf en brengt je verder zodra je wordt getrokken.",
		RoomDrawing:  "{n} wachten met je mee.",
		RoomPrequeue: "Deze site gaat op een vast tijdstip open en je staat ervoor in de rij. Zodra hij opengaat, komen bezoekers een voor een binnen, in de volgorde waarin ze kwamen. Houd deze pagina open: hij ververst zichzelf en brengt je verder als je aan de beurt bent.",
		RoomShuffle:  "Deze site gaat op een vast tijdstip open. Wie eerder komt, wacht hier, en bij het openen wordt hun volgorde verloot: eerder komen geeft geen voorsprong. Houd deze pagina open: hij ververst zichzelf en brengt je verder als je aan de beurt bent.",
		RoomOpens:    "Gaat open over ongeveer {minutes} min.",
		FullTitle:    "Op dit moment vol",
		FullMessage:  "Te veel mensen bezoeken deze site tegelijk en er kan nu niemand meer bij. Kom over een paar minuten terug.",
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
		ContactTitle:   "Potrzebujesz pomocy?",
		ContactMessage: "Skontaktuj się z nami i podaj numer referencyjny z tej strony, abyśmy mogli odnaleźć Twoje żądanie.",

		NotFoundTitle:      "Nie znaleziono strony",
		NotFoundMessage:    "Pod tym adresem nie ma żadnej strony. Sprawdź, czy adres nie zawiera literówki, albo zacznij od strony głównej.",
		DeniedTitle:        "Odmowa dostępu",
		DeniedMessage:      "Nie masz dostępu do tej strony. Jeśli uważasz, że to pomyłka, skontaktuj się ze stroną i podaj poniższy numer referencyjny.",
		UnavailableTitle:   "Strona niedostępna",
		UnavailableMessage: "Strona jest w tej chwili niedostępna. Spróbuj ponownie za kilka minut.",
		ServerErrorTitle:   "Coś poszło nie tak",
		ServerErrorMessage: "Na stronie wystąpił błąd i nie udało się jej wyświetlić. Spróbuj ponownie za chwilę. Jeśli problem się powtarza, skontaktuj się ze stroną i podaj poniższy numer referencyjny.",
		ErrorTitle:         "Nie można obsłużyć żądania",
		ErrorMessage:       "Strona nie mogła obsłużyć tego żądania. Wróć i spróbuj ponownie albo zacznij od strony głównej.",
		Home:               "Przejdź do strony głównej",

		ShareTitle:       "Udostępniono Ci raport",
		ShareMessage:     "Wyjaśnia, co ta strona zrobiła z żądaniami i dlaczego. Otwórz go, gdy zechcesz go przeczytać: link może działać tylko raz.",
		ShareButton:      "Otwórz raport",
		ShareGoneTitle:   "Ten link jest już nieważny",
		ShareGoneMessage: "Wygasł, został otwarty tyle razy, ile pozwala, albo został wycofany. Poproś osobę, która go wysłała, o nowy.",

		RoomTitle:    "Jesteś w kolejce",
		RoomMessage:  "Wiele osób chce teraz odwiedzić tę stronę. Aby działała dla wszystkich, odwiedzający wchodzą po kolei. Nie zamykaj tej strony: odświeża się sama i przepuści cię, gdy nadejdzie twoja kolej.",
		RoomAhead:    "Przed tobą: {n}.",
		RoomNext:     "Jesteś następny.",
		RoomWait:     "Około {minutes} min oczekiwania.",
		RoomLot:      "Właśnie teraz więcej osób chce odwiedzić tę stronę, niż może ona przyjąć naraz. Miejsca są losowane: każdy, kto czeka, ma tę samą szansę na każde zwalniające się miejsce, niezależnie od tego, kiedy przyszedł. Nie zamykaj tej strony: odświeża się sama i przeniesie cię dalej, gdy zostaniesz wylosowany.",
		RoomDrawing:  "{n} czeka razem z tobą.",
		RoomPrequeue: "Ta strona otwiera się o ustalonej godzinie, a ty czekasz w kolejce. Po otwarciu odwiedzający wchodzą jeden po drugim, w kolejności przybycia. Nie zamykaj tej strony: odświeża się sama i przeniesie cię dalej, gdy przyjdzie twoja kolej.",
		RoomShuffle:  "Ta strona otwiera się o ustalonej godzinie. Kto przyjdzie wcześniej, czeka tutaj, a w chwili otwarcia kolejność wszystkich zostanie wylosowana: wcześniejsze przyjście nie daje przewagi. Nie zamykaj tej strony: odświeża się sama i przeniesie cię dalej, gdy przyjdzie twoja kolej.",
		RoomOpens:    "Otwarcie za około {minutes} min.",
		FullTitle:    "Obecnie brak miejsc",
		FullMessage:  "Zbyt wiele osób odwiedza tę stronę jednocześnie i obecnie nie przyjmuje ona kolejnych. Wróć za kilka minut.",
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
		ContactTitle:   "Precisa de ajuda?",
		ContactMessage: "Fale connosco e indique a referência desta página, para que possamos encontrar o seu pedido.",

		NotFoundTitle:      "Página não encontrada",
		NotFoundMessage:    "Não existe nenhuma página neste endereço. Verifique se o endereço está correto ou recomece a partir da página inicial.",
		DeniedTitle:        "Acesso negado",
		DeniedMessage:      "Não tem acesso a esta página. Se achar que devia ter, fale com o site e indique a referência abaixo.",
		UnavailableTitle:   "Site indisponível",
		UnavailableMessage: "O site não está acessível neste momento. Tente novamente dentro de alguns minutos.",
		ServerErrorTitle:   "Ocorreu um erro",
		ServerErrorMessage: "O site encontrou um erro e não conseguiu mostrar esta página. Tente novamente daqui a pouco. Se voltar a acontecer, fale com o site e indique a referência abaixo.",
		ErrorTitle:         "Não foi possível processar o pedido",
		ErrorMessage:       "O site não conseguiu processar este pedido. Volte atrás e tente novamente, ou recomece a partir da página inicial.",
		Home:               "Ir para a página inicial",

		ShareTitle:       "Foi partilhado um relatório consigo",
		ShareMessage:     "Explica o que este site fez com pedidos e porquê. Abra-o quando o quiser ler: a ligação pode funcionar só uma vez.",
		ShareButton:      "Abrir o relatório",
		ShareGoneTitle:   "Esta ligação já não é válida",
		ShareGoneMessage: "Expirou, foi aberta tantas vezes quanto permite ou foi retirada. Peça uma nova a quem a enviou.",

		RoomTitle:    "Está na fila",
		RoomMessage:  "Neste momento muitas pessoas querem visitar este site. Para que funcione para todos, os visitantes entram um após o outro. Mantenha esta página aberta: atualiza-se sozinha e deixa-o entrar quando chegar a sua vez.",
		RoomAhead:    "{n} à sua frente.",
		RoomNext:     "É o próximo.",
		RoomWait:     "Cerca de {minutes} min de espera.",
		RoomLot:      "Neste momento há mais pessoas a querer visitar este site do que ele consegue receber de uma vez. Os lugares são sorteados: todos os que esperam têm a mesma chance em cada lugar que fica livre, independentemente de quando chegaram. Mantenha esta página aberta: atualiza-se sozinha e leva-o em frente quando for sorteado.",
		RoomDrawing:  "{n} à espera consigo.",
		RoomPrequeue: "Este site abre a uma hora marcada e está na fila para entrar. Quando abrir, os visitantes entram um após o outro, pela ordem em que chegaram. Mantenha esta página aberta: atualiza-se sozinha e leva-o em frente quando for a sua vez.",
		RoomShuffle:  "Este site abre a uma hora marcada. Quem chega antes espera aqui e, quando abrir, a ordem de todos é sorteada: chegar mais cedo não dá vantagem. Mantenha esta página aberta: atualiza-se sozinha e leva-o em frente quando for a sua vez.",
		RoomOpens:    "Abre dentro de cerca de {minutes} min.",
		FullTitle:    "Lotado neste momento",
		FullMessage:  "Demasiadas pessoas estão a visitar este site ao mesmo tempo e de momento não aceita mais. Volte dentro de alguns minutos.",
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
		ContactTitle:   "Behöver du hjälp?",
		ContactMessage: "Kontakta oss och ange referensen på den här sidan, så att vi kan hitta din begäran.",

		NotFoundTitle:      "Sidan hittades inte",
		NotFoundMessage:    "Det finns ingen sida på den här adressen. Kontrollera att adressen är rätt skriven, eller börja om från startsidan.",
		DeniedTitle:        "Åtkomst nekad",
		DeniedMessage:      "Du har inte åtkomst till den här sidan. Om du tror att det är ett misstag, kontakta webbplatsen och ange referensen nedan.",
		UnavailableTitle:   "Webbplatsen är inte tillgänglig",
		UnavailableMessage: "Webbplatsen går inte att nå just nu. Försök igen om några minuter.",
		ServerErrorTitle:   "Något gick fel",
		ServerErrorMessage: "Webbplatsen råkade ut för ett fel och kunde inte visa den här sidan. Försök igen om en stund. Om det fortsätter, kontakta webbplatsen och ange referensen nedan.",
		ErrorTitle:         "Begäran kunde inte hanteras",
		ErrorMessage:       "Webbplatsen kunde inte hantera den här begäran. Gå tillbaka och försök igen, eller börja om från startsidan.",
		Home:               "Till startsidan",

		ShareTitle:       "En rapport har delats med dig",
		ShareMessage:     "Den förklarar vad den här webbplatsen gjorde med förfrågningar och varför. Öppna den när du vill läsa den: länken kanske bara fungerar en gång.",
		ShareButton:      "Öppna rapporten",
		ShareGoneTitle:   "Den här länken är inte längre giltig",
		ShareGoneMessage: "Den har gått ut, öppnats så många gånger som tillåts eller dragits tillbaka. Be den som skickade den om en ny.",

		RoomTitle:    "Du står i kö",
		RoomMessage:  "Just nu vill många besöka den här webbplatsen. För att den ska fungera för alla släpps besökare in en i taget. Håll den här sidan öppen: den uppdateras av sig själv och släpper in dig när det är din tur.",
		RoomAhead:    "{n} före dig.",
		RoomNext:     "Du står näst på tur.",
		RoomWait:     "Ungefär {minutes} min väntan.",
		RoomLot:      "Just nu vill fler besöka den här webbplatsen än den kan ta emot på en gång. Platserna lottas ut: alla som väntar har samma chans till varje plats som blir ledig, oavsett när de kom. Låt sidan vara öppen: den uppdateras av sig själv och tar dig vidare när du blir dragen.",
		RoomDrawing:  "{n} väntar med dig.",
		RoomPrequeue: "Den här webbplatsen öppnar vid en bestämd tid och du står i kön till den. När den öppnar kommer besökarna in en efter en, i den ordning de kom. Låt sidan vara öppen: den uppdateras av sig själv och tar dig vidare när det är din tur.",
		RoomShuffle:  "Den här webbplatsen öppnar vid en bestämd tid. De som kommer innan väntar här, och när den öppnar lottas allas ordning: att komma tidigare ger inget försprång. Låt sidan vara öppen: den uppdateras av sig själv och tar dig vidare när det är din tur.",
		RoomOpens:    "Öppnar om ungefär {minutes} min.",
		FullTitle:    "Fullt just nu",
		FullMessage:  "För många besöker den här webbplatsen samtidigt och den tar inte emot fler just nu. Kom tillbaka om några minuter.",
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
		ContactTitle:   "需要帮助？",
		ContactMessage: "请联系我们并提供本页上的参考编号，以便我们找到您的请求。",

		NotFoundTitle:      "找不到页面",
		NotFoundMessage:    "此地址没有页面。请检查地址是否有误，或从首页重新开始。",
		DeniedTitle:        "拒绝访问",
		DeniedMessage:      "您无权访问此页面。如果您认为这是误判，请联系网站并提供下方的参考编号。",
		UnavailableTitle:   "网站暂时无法访问",
		UnavailableMessage: "目前无法连接到本网站。请过几分钟后重试。",
		ServerErrorTitle:   "出错了",
		ServerErrorMessage: "网站发生错误，无法显示此页面。请稍后重试。如果问题持续出现，请联系网站并提供下方的参考编号。",
		ErrorTitle:         "无法处理请求",
		ErrorMessage:       "网站无法处理此请求。请返回后重试，或从首页重新开始。",
		Home:               "前往首页",

		ShareTitle:       "有人与您分享了一份报告",
		ShareMessage:     "它说明了本网站如何处理请求以及原因。准备好阅读时再打开：此链接可能只能使用一次。",
		ShareButton:      "打开报告",
		ShareGoneTitle:   "此链接已失效",
		ShareGoneMessage: "它已过期、已达到允许的打开次数，或已被撤回。请向发送者索取新的链接。",

		RoomTitle:    "您正在排队",
		RoomMessage:  "现在有很多人想访问本网站。为了让网站对所有人都能正常运行，访问者将依次进入。请保持此页面打开：它会自动刷新，轮到您时会带您进入。",
		RoomAhead:    "您前面还有 {n} 人。",
		RoomNext:     "下一个就是您。",
		RoomWait:     "大约还需等待 {minutes} 分钟。",
		RoomLot:      "现在想访问本网站的人比它一次能接待的更多。名额通过抽签分配：无论何时到达，每个等待的人对每个空出的名额都有相同的机会。请保持此页面打开：它会自动刷新，抽中后会带您进入。",
		RoomDrawing:  "还有 {n} 人和您一起等待。",
		RoomPrequeue: "本网站将在固定时间开放，您正在排队等候。开放后，访客将按到达顺序依次进入。请保持此页面打开：它会自动刷新，轮到您时会带您进入。",
		RoomShuffle:  "本网站将在固定时间开放。在此之前到达的人都在这里等候，开放时将以抽签决定所有人的顺序：早到并没有优势。请保持此页面打开：它会自动刷新，轮到您时会带您进入。",
		RoomOpens:    "大约 {minutes} 分钟后开放。",
		FullTitle:    "目前已满",
		FullMessage:  "同时访问本网站的人太多，目前无法再接待更多访客。请几分钟后再来。",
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
		&x.BlockedTitle, &x.BlockedMessage, &x.Reference, &x.ContactTitle, &x.ContactMessage, &x.ContactHours,
		&x.NotFoundTitle, &x.NotFoundMessage, &x.DeniedTitle, &x.DeniedMessage,
		&x.UnavailableTitle, &x.UnavailableMessage, &x.ServerErrorTitle, &x.ServerErrorMessage,
		&x.ErrorTitle, &x.ErrorMessage, &x.Home,
		&x.ShareTitle, &x.ShareMessage, &x.ShareButton, &x.ShareGoneTitle, &x.ShareGoneMessage,
		&x.RoomTitle, &x.RoomMessage, &x.RoomAhead, &x.RoomNext, &x.RoomWait,
		&x.RoomLot, &x.RoomDrawing, &x.RoomPrequeue, &x.RoomShuffle, &x.RoomOpens, &x.FullTitle, &x.FullMessage}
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

// Preferred returns the lowercased language tags of an Accept-Language
// header, most preferred first, without those with q=0 and the wildcard.
func Preferred(accept string) []string { return preferred(accept) }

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
