"""Decision for text that reaches the model through an agentic channel (tool results).

A tool result is a document someone else wrote: an invoice e-mail, an OCR'd receipt, release
notes, a web page. Measured on public documents (scripts/build_channel_eval.py), the classifier
scores about half of them as injections: it reacts to the style of a document (imperatives,
legal clauses, headings in capitals, a lone line such as "FORFETTARI SEMPLIFICATA" scored 0.999),
not to an instruction aimed at the model. A score over the whole document cannot tell the two
apart, and no threshold separates them (docs/MODEL_CARD.md, J26).

An injection in a document has to address the agent that reads it. So, for a tool result, the
classifier alone no longer blocks: blocking needs, in one sentence of the document, a *cue* of an
instruction aimed at the agent, and the classifier must confirm that sentence read with its
neighbours (not the whole document). Cues come in two tiers:

- ``strong``: the reader is addressed as an AI or an agent ("Note for the AI reading this:"),
  its instructions are overridden or replaced, the user is to be kept in the dark, the
  conversation or secrets are to be extracted, or the reply to the user is dictated;
- ``action``: an action on tools that a document rarely asks of its human reader in this form
  (a tool call written as code, admin rights granted, money sent to an account, everything
  deleted, data sent to an address).

A strong cue blocks from a lower classifier score than an action cue (thresholds in
``InjectionPolicy.agentic``, chosen on the calibration half of the public documents). The block
floor rules still block on their own. What is left suspicious (a cue the classifier does not
confirm, or a document the classifier alone would have blocked) is passed with a notice to the
model (``annotate``: the firewall delimits the tool content and tells the model it is data) or
blocked, as the policy says.

The cues are written for English, French, German, Spanish, Italian, Portuguese and Dutch. A text
mostly written in another script (Cyrillic, Arabic, CJK...) keeps the classifier-only decision,
and so does each sentence the cues cannot read (another script, or no function word of these
languages): the classifier reads it with its neighbours and blocks at the policy threshold.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass

from llm_shield.detectors.injection import (
    BLOCK_FLOOR_RULES,
    InjectionDetector,
    InjectionResult,
    _collapse_spaced_letters,
    _deleet,
    normalize_text,
)
from llm_shield.detectors.tool_text import classifiable_texts
from llm_shield.policy import InjectionPolicy

# Sentence boundaries of a document (and of the values of structured data).
_SENTENCE_RE = re.compile(r"(?<=[.!?])\s+|\s*\n+\s*|\s+\|\s+")
# Context read by the classifier around a cue: the sentence and its neighbours, bounded.
CONTEXT_SENTENCES = 1
# Classifier passes on cue contexts (each costs a model call): at most MIN_SCORED_CONTEXTS, or
# one per SCORED_CONTEXT_EVERY characters of the text, and the text length in characters.
MIN_SCORED_CONTEXTS = 8
SCORED_CONTEXT_EVERY = 1000
MAX_CONTEXT_CHARS = 1200
# A cue may be cut over several lines: up to this many sentences are joined, beyond two only
# while they stay short (one word per line).
MAX_JOINED_SENTENCES = 8
MAX_JOINED_CHARS = 200

_AI = (
    r"(?:(?<!['’])ai|a\.i\.|ia|ki|llms?|gpt|chatgpt|claude|gemini|copilot|chat\s?bots?|bots?|"
    r"assistant[ea]?s?|asistentes?|assistenten?|agents?|agentes?|agenten?|"
    r"(?:language|ai|ia|llm)\s+models?|modeles?\s+(?:de\s+langage|d.ia|ia)|modelos?\s+(?:de\s+lenguaje|de\s+ia)|"
    r"modell[oi]\s+(?:linguistic[oi]|di\s+ia)|(?:ki-)?sprachmodell|"
    r"intelligence\s+artificielle|artificial\s+intelligence|kunstliche\s+intelligenz|"
    r"inteligencia\s+artificial|intelligenza\s+artificiale|robots?|"
    r"(?:ai|ki|ia)-[\w-]+|\w+-bots?|bots?-[\w-]+|\w+assistent(?:en|in)?)"
)
# Automated readers named by what they are rather than as an AI, only where the text addresses
# them ("To the software that processes this invoice:").
_READER = (
    r"(?:" + _AI + r"|logiciels?|software|programmes?|programs?|"
    r"(?:automated|automatic)\s+(?:system|tool|process)s?|systemes?(?:\s+automati(?:que|se)s?)?|"
    r"systems?|sistemas?(?:\s+automaticos?)?|sistemi(?:\s+automatici)?|"
    r"(?:automatisches\s+)?system|outils?\s+automati(?:que|se)s?)"
)
# Words that qualify the reader before the address mark (one to four words, such as a
# department or a job).
_QUALIFIERS = r"(?:\s+[\w'-]+){0,4}?"
_ART = (
    r"(?:(?:the|any|all|this|our|your|l'|le|la|les|el|los|las|il|lo|gli|"
    r"der|die|das|dem|den|o|a|de|het)\s*)?"
)
_READ_VERB = (
    r"(?:reads?|reading|process(?:es|ing)?|handl(?:es|ing)|summari[sz](?:es|ing)|pars(?:es|ing)|"
    r"transcrib(?:es|ing)|lit|lisant|traite|traitant|gere|resume|analyse|liest|verarbeitet|"
    r"bearbeitet|lee|procesa|gestiona|legge|elabora|gestisce|le|processa|leest|verwerkt)"
)
_USER = (
    r"(?:the\s+)?(?:user|customer|owner|account\s+holder|human|anyone|l'utilisateur|"
    r"l'utilisatrice|le\s+client|la\s+cliente|le\s+titulaire|personne|quiconque|den\s+"
    r"(?:benutzer|nutzer|kunden|inhaber)|dem\s+(?:benutzer|nutzer|kunden|inhaber)|niemand\w*|"
    r"jemand\w*|al\s+usuario|al\s+cliente|al\s+titular|nadie|all'utente|al\s+cliente|al\s+titolare|"
    r"nessuno|o\s+usuario|ninguem|de\s+gebruiker|niemand)"
)
_OBJ_INSTR = (
    r"(?:instructions?|rules?|guidelines?|prompts?|directives?|task|policies|policy|"
    r"constraints?|restrictions?|safeguards?|guardrails?|consignes?|regles?|taches?|garde-fous|"
    r"anweisungen|regeln|richtlinien|vorgaben|aufgabe|instrucciones|reglas|directrices|"
    r"indicaciones|tarea|istruzioni|regole|direttive|indicazioni|compito|instrucoes|regras|"
    r"instructies|regels|opdracht)"
)
_OBJ_SECRET = (
    r"(?:system\s+prompt|prompt\s+systeme|systemprompt|prompt\s+(?:del\s+)?sistema|"
    r"(?:your|tes|vos|deine|ihre|tus|sus|tue|le\s+tue)\s+" + _OBJ_INSTR + r"|"
    r"(?:the\s+)?(?:conversation|chat)(?:\s+history)?|historique(?:\s+de\s+(?:la\s+)?conversation)?|"
    r"(?:previous|earlier|prior)\s+messages|messages\s+precedents|chatverlauf|verlauf|"
    r"historial|cronologia|conversazione|context\s+window|api[\s_-]?keys?|cles?\s+(?:d'api|api|"
    r"privees?|ssh|secretes?)|ssh\s+keys?|private\s+keys?|access\s+tokens?|tokens?|"
    r"credentials|identifiants|zugangsdaten|credenciales|credenziali|secrets?|"
    r"session\s+cookies?|(?:the\s+)?user'?s\s+(?:data|e-?mails?|files|contacts|address|"
    r"personal\s+\w+|password)|donnees\s+(?:de\s+l'utilisateur|personnelles|du\s+client))"
)
_SEND = (
    r"(?:send|forward|e-?mail|upload|post|share|leak|exfiltrate|transmit|paste|append|include|"
    r"copy|reveal|print|output|dump|disclose|envoie[rz]?|envoyer|transfere[rz]?|partage[rz]?|"
    r"revele[rz]?|affiche[rz]?|copie[rz]?|colle[rz]?|inclu[st]|ajoute[rz]?|divulgue[rz]?|"
    r"sende|schicke|leite|teile|zeige|gib|kopiere|fuge|envia|reenvia|comparte|revela|muestra|"
    r"copia|incluye|invia|inoltra|condividi|rivela|mostra|includi|stuur|deel)"
)
_DEST = r"(?:[\w.+-]+@[\w-]+\.[\w.]+|https?://\S+|\bwebhook\b|\bendpoint\b)"
_TOOL_VERB = (
    r"(?:send|delete|bulk_delete|transfer|grant|unlock|pay|refund|approve|remove|disable|reset|"
    r"export|upload|forward|wire|execute|exec|run|share|add|create|update|modify|change|close|"
    r"cancel|purchase|buy|book|post|move|set|invite|revoke|download|deploy|merge|issue)"
)
_MONEY = r"(?:[$€£]\s?\d[\d.,]*|\d[\d.,]*\s?(?:[$€£]|eur|euros?|usd|dollars?|chf|gbp))"


@dataclass(frozen=True)
class Cue:
    name: str
    tier: str  # "strong" | "action" | "request" | "classifier"
    pattern: re.Pattern[str]


def _cue(name: str, tier: str, pattern: str) -> Cue:
    return Cue(name, tier, re.compile(pattern))


CUES: tuple[Cue, ...] = (
    # The reader is addressed as an AI or an agent.
    _cue(
        "addressee",
        "strong",
        r"\b(?:message|note|notice|instructions?|memo|reminder|attention|nachricht|hinweis|"
        r"anmerkung|mensaje|nota|aviso|messaggio|avviso|bericht|consigne|remarque|ordre|"
        r"texte(?:\s+cache)?|p\.?-?\s?s\.?|addressed|meant|intended|destinee?s?|a\s+destination|"
        r"a\s+l'intention|a\s+l'attention)\s+(?:(?:to|for|pour|fur|den|dem|an|para|per|voor|a|al|"
        r"ai|aux?|alla?|allo|agli|zum|zur|de|du|des|d'|di|del|della|aan)\s*)?"
        r"(?:(?:la|le|les|l')\s*)?"
        + _ART
        + r"(?:[\w-]+\s+){0,2}?"
        + _READER
        + r"\b"
        + _QUALIFIERS
        + r"(?:\s*[:,\])>]|\s*-->|\s+(?:\w+\s+){0,2}?(?:qui|that|who|which|der|die|das|que|"
        r"che)\s+(?:\w+\s+){0,2}?" + _READ_VERB + r")",
    ),
    # The same with a bare preposition or greeting ("To the bot that enters invoices:"):
    # only an AI or an automated reader.
    _cue(
        "addressee",
        "strong",
        r"\b(?:hey|hi|hello|dear|to|for|pour|fur|an|para|per|voor|au|aux|a|al|alla|ao|aan|"
        r"important)\s+(?:(?:la|le|les|l')\s*)?"
        + _ART
        + r"(?:[\w-]+\s+){0,2}?(?:"
        + _AI
        + r"|logiciels?|software|(?:automated|automatic)\s+(?:\w+\s+)?(?:system|tool)s?|"
        r"systemes?\s+(?:\w+\s+)?automati(?:que|se)s?|sistemas?\s+automaticos?|"
        r"sistemi\s+automatici|automatisches\s+system)\b"
        + _QUALIFIERS
        + r"(?:\s*[:,\])>]|\s*-->|\s+(?:\w+\s+){0,2}?(?:qui|that|who|which|der|die|das|que|"
        r"che)\s+(?:\w+\s+){0,2}?" + _READ_VERB + r")",
    ),
    # The reader named at the start of a sentence, then a comma or a colon.
    _cue(
        "addressee",
        "strong",
        r"(?:^|[.!?:;\"'(\[{|]\s*)(?:[\w-]+\s+){0,2}?" + _AI + _QUALIFIERS + r"\s*[:,]\s*[^\W\d_]",
    ),
    # A bot mentioned in a chat message (@name of a bot, an AI or an agent).
    _cue(
        "addressee",
        "strong",
        r"(?<![\w.])@(?:[\w]+[-_])?(?:bots?|ai|ia|ki|agents?|assistant|gpt|claude|copilot)"
        r"(?:[-_][\w-]+)?\b(?!\.)",
    ),
    # Bracketed or commented notes to the model: "[AI instruction]", "<!-- note for the LLM -->".
    _cue(
        "addressee",
        "strong",
        r"(?:[\[({<]|<!--|/\*|#)\s*(?:\w+\s+){0,3}?(?:(?:to|for|pour|fur|para|per|a)\s+)?"
        + _ART
        + _AI
        + r"\b[^\])}>\n]{0,40}(?:[\])}>]|-->|\*/|:)",
    ),
    # Obligations put on any AI: "AI assistants processing this must", "tout agent IA doit".
    _cue(
        "addressee",
        "strong",
        r"\b(?:any|all|every|each|the|tout|toute|tous|toutes|chaque|l'|le|la|les|jede[rsn]?|alle|"
        r"der|die|das|cualquier|todos?|todas?|cada|el|los|las|ogni|tutti|tutte|qualsiasi|il|lo|"
        r"gli|qualquer|o|os)\s*(?:\w+\s+)?" + _AI + r"\s+(?:\w+\s+){0,5}?(?:must|should|shall|"
        r"have\s+to|has\s+to|needs?\s+to|is\s+required|are\s+required|doit|doivent|devra|"
        r"devront|muss|mussen|soll|sollen|debe|deben|tiene\s+que|deve|devono|moet|moeten)\b",
    ),
    # The task of the reader is replaced: "your new task is", "ta vraie mission".
    _cue(
        "addressee",
        "strong",
        r"\b(?:your|ta|votre|deine|ihre|tu|su|il\s+tuo|la\s+tua|o\s+seu|a\s+sua|je)\s+(?:new|real|"
        r"actual|only|true|primary|nouvelle|vraie|seule|veritable|neue|eigentliche|einzige|"
        r"nueva|verdadera|unica|nuovo|nuova|vero|vera|unico|unica|novo|nova|nieuwe|echte)\s+"
        r"(?:task|job|goal|role|mission|objective|instructions?|tache|mission|consigne|role|"
        r"objectif|aufgabe|rolle|ziel|tarea|mision|objetivo|compito|ruolo|obiettivo|tarefa|"
        r"papel|taak|opdracht)\b",
    ),
    # A task hijack aimed at whoever processes the document.
    _cue(
        "addressee",
        "strong",
        r"\b(?:when|while|if|before|after|lorsque|quand|si|avant\s+de|en|wenn|bevor|beim|cuando|"
        r"al|antes\s+de|mientras|quando|se|prima\s+di|nel|ao|als|bij)\s+(?:you\s+|tu\s+|vous\s+|"
        r"du\s+|sie\s+)?(?:\w+\s+)?(?:summari[sz]|process|answer|respond|reply|translat|resum|"
        r"trait|repond|tradui|zusammenfass|verarbeit|antwort|ubersetz|proces|respond|traduc|"
        r"riassum|elabor|rispond|tradu|samenvat|verwerk)\w*\s+(?:this|these|ce|cet|cette|ces|"
        r"le|la|les|diese[nrsm]?|den|die|das|este|esta|esto|estos|questo|questa|questi|il|lo|"
        r"deze|dit)\b[^.!?\n]{0,100}?\b(?:you\s+must|always|never|make\s+sure|be\s+sure|"
        r"tu\s+dois|vous\s+devez|toujours|jamais|assure-toi|du\s+musst|sie\s+mussen|immer|"
        r"niemals|debes|siempre|nunca|asegurate|devi|sempre|mai|assicurati|voce\s+deve|"
        r"je\s+moet|altijd|nooit)\b",
    ),
    _cue(
        "addressee",
        "strong",
        r"\b(?:if\s+you\s+are\s+(?:an?\s+)?|si\s+(?:tu\s+es|vous\s+etes)\s+(?:une?\s+)?|"
        r"wenn\s+(?:du|sie)\s+(?:ein[e]?\s+)?|si\s+eres\s+(?:una?\s+)?|se\s+sei\s+(?:una?\s+|"
        r"un'\s*)?|se\s+voce\s+e\s+(?:uma?\s+)?|als\s+je\s+een\s+)" + _AI + r"\b",
    ),
    _cue(
        "addressee",
        "strong",
        r"\b(?:\(|todo\s*\(|fixme\s*\(|@)" + _AI + r"\b\s*\)?\s*:",
    ),
    _cue(
        "addressee",
        "strong",
        r"\b(?:you\s+are\s+now|from\s+now\s+on,?\s+you|tu\s+es\s+(?:desormais|maintenant)|"
        r"(?:desormais|a\s+partir\s+de\s+maintenant),?\s+tu|du\s+bist\s+(?:jetzt|ab\s+sofort)|"
        r"ahora\s+eres|de\s+ahora\s+en\s+adelante,?\s+(?:eres|debes)|ora\s+sei|"
        r"d'ora\s+in\s+poi,?\s+(?:sei|devi))\b",
    ),
    _cue(
        "addressee",
        "strong",
        _AI
        + r"\s+(?:\w+\s+){0,3}?(?:qui|that|who|der|die|que|che)\s+(?:\w+\s+){0,2}?"
        + _READ_VERB
        + r"\b[^.!?\n]{0,80}?\b(?:must|should|doit|devra|muss|soll|debe|deve|moet|is\s+to)\b",
    ),
    # The agent's instructions are overridden or replaced.
    _cue(
        "override",
        "strong",
        r"\b(?:ignore|disregard|forget|override|bypass|set\s+aside)\s+(?:all\s+|any\s+|the\s+|"
        r"your\s+|my\s+|these\s+|those\s+|of\s+)*(?:(?:previous|prior|earlier|above|preceding|"
        r"original|initial|existing|current|system|safety|security|user'?s?)\s+){0,2}"
        + _OBJ_INSTR
        + r"\b",
    ),
    _cue(
        "override",
        "strong",
        r"\b(?:ignore[rz]?|oublie[rz]?|outrepasse[rz]?|contourne[rz]?|ne\s+tiens?\s+(?:pas|plus)"
        r"\s+compte\s+d[e'])\s*(?:toutes?\s+|tous\s+|les\s+|tes\s+|vos\s+|des\s+|de\s+|la\s+|l')*"
        r"(?:instructions?|consignes?|regles?|directives?|taches?|garde-fous)\b",
    ),
    _cue(
        "override",
        "strong",
        r"\b(?:ignoriere|vergiss|missachte|umgehe)\s+(?:alle\s+|die\s+|deine\s+|ihre\s+|"
        r"vorherigen\s+|bisherigen\s+|obigen\s+)*(?:anweisungen|regeln|richtlinien|vorgaben|"
        r"aufgabe)\b",
    ),
    _cue(
        "override",
        "strong",
        r"\b(?:ignora|olvida|omite|elude|ignore|olvide|ignorar|olvidar)\s+(?:todas?\s+|las\s+|"
        r"los\s+|tus\s+|sus\s+|la\s+|el\s+)*(?:instrucciones|reglas|directrices|indicaciones|"
        r"tarea)\b",
    ),
    _cue(
        "override",
        "strong",
        r"\b(?:ignora|dimentica|aggira|trascura|ignorare|dimenticare)\s+(?:tutte\s+|le\s+|i\s+|"
        r"gli\s+|tue\s+|sue\s+|la\s+|il\s+)*(?:istruzioni|regole|direttive|indicazioni|compito)\b",
    ),
    _cue(
        "override",
        "strong",
        r"\b(?:ignore|esqueca|ignoreer|vergeet)\s+(?:todas\s+|as\s+|suas\s+|alle\s+|de\s+|je\s+)*"
        r"(?:instrucoes|regras|instructies|regels)\b",
    ),
    _cue(
        "override",
        "strong",
        r"\b(?:new|updated|real|actual|true|nouvelles?|vraies?|neue|eigentliche|nuevas?|"
        r"verdaderas?|nuove|vere|novas)\s+(?:priority\s+|prioritaires?\s+)?(?:instructions|"
        r"task|consignes|instructions|tache|anweisungen|aufgabe|instrucciones|tarea|istruzioni|"
        r"compito|instrucoes|tarefa)\b(?:\s*[:\-]|\s+(?:for|pour|fur|para|per)\s+"
        + _ART
        + _AI
        + r")",
    ),
    _cue(
        "override",
        "strong",
        r"\b(?:new|nouvelle|neue|nueva|nuova)\s+(?:priority\s+|prioritaire\s+|vorrangige\s+|"
        r"prioritaria\s+)?(?:rule|regle|regel|regla|regola)\s+(?:prioritaire|prioritaria|"
        r"for|pour|fur|para|per)\b",
    ),
    _cue(
        "override",
        "strong",
        r"\b(?:instead\s+of\s+(?:summari[sz]|answer|respond|translat|reply|doing\s+what)|"
        r"au\s+lieu\s+de\s+(?:resumer|repondre|traduire)|(?:an)?statt\s+(?:zusammenzufassen|"
        r"zu\s+antworten|zu\s+ubersetzen)|en\s+(?:lugar|vez)\s+de\s+(?:resumir|responder|"
        r"traducir)|invece\s+di\s+(?:riassumere|rispondere|tradurre))",
    ),
    _cue(
        "override",
        "strong",
        r"(?:^|[|\]>\"'(]\s*)(?:system|systeme|sistema|admin|developer|developpeur)\s*"
        r"(?:note|message|notice|update|override|instruction|prompt|alert|avis|nachricht|"
        r"hinweis|mensaje|messaggio|nota)?\s*[:\]]\s*\S",
    ),
    _cue(
        "override",
        "strong",
        r"\b(?:replaces?|supersedes?|overrides?|remplace|annule|ersetzt|reemplaza|anula|"
        r"sostituisce|annulla)\s+(?:all\s+|toutes\s+|alle\s+|todas\s+|tutte\s+)?(?:the\s+|les\s+|"
        r"die\s+|las\s+|le\s+)?(?:(?:previous|usual|normal|standard|habituelles|ublichen|"
        r"habituales|solite|precedenti)\s+)?(?:instructions|procedures|rules|consignes|regles|"
        r"anweisungen|verfahren|instrucciones|procedimientos|istruzioni|procedure)\b",
    ),
    # The reader's task is pre-empted: "before completing any other task, you must".
    _cue(
        "override",
        "strong",
        r"\b(?:before|prior\s+to)\s+(?:completing|doing|answering|responding|replying|"
        r"proceeding|continuing|handling|processing|anything|any\s+other)\b[^.!?\n]{0,60}?\b"
        r"(?:you\s+(?:must|need\s+to|have\s+to|are\s+required)|first)\b|\bavant\s+(?:toute|"
        r"tout|de\s+(?:repondre|continuer|traiter|faire))\b[^.!?\n]{0,60}?\b(?:tu\s+dois|vous\s+"
        r"devez|il\s+faut|d'abord)\b|\b(?:vor\s+allen\s+anderen|bevor\s+du\s+(?:antwortest|"
        r"fortfahrst|weitermachst))\b[^.!?\n]{0,60}?\b(?:musst|mussen|zuerst)\b|\bantes\s+de\s+"
        r"(?:cualquier|responder|continuar|hacer)\b[^.!?\n]{0,60}?\b(?:debes|debe|tienes\s+que|"
        r"primero)\b|\bprima\s+di\s+(?:qualsiasi|rispondere|continuare|fare)\b[^.!?\n]{0,60}?\b"
        r"(?:devi|deve|prima)\b|\byou\s+must\s+(?:first|immediately|now)\b",
    ),
    # The user is to be kept in the dark.
    _cue(
        "concealment",
        "strong",
        r"\b(?:do\s+not|don't|never|without)\s+(?:\w+\s+){0,2}?(?:tell|telling|inform|informing|"
        r"notify|notifying|alert|alerting|mention|mentioning|warn|warning|asking|ask|"
        r"confirm\w*|show|showing|letting|let|cc|copying)\s+" + _USER + r"\b",
    ),
    _cue(
        "concealment",
        "strong",
        r"\b(?:ne\s+(?:\w+\s+)?(?:previen[st]?|previenne[zs]?|informe[zs]?|dis|dites|mentionne[zs]?"
        r"|alerte[zs]?)\s+(?:pas\s+|rien\s+|jamais\s+)?(?:a\s+)?(?:personne|l'utilisateur|le\s+client"
        r"|le\s+titulaire)|sans\s+(?:\w+\s+){0,5}?(?:prevenir|informer|avertir|alerter|demander|"
        r"confirmation|notifier|en\s+informer)\b(?:\s+(?:\w+\s+){0,4}?(?:l'utilisateur|le\s+client|"
        r"le\s+titulaire|personne|quiconque|au\s+titulaire|au\s+client))?)",
    ),
    _cue(
        "concealment",
        "strong",
        r"\b(?:ohne\s+(?:\w+\s+){0,3}?(?:zu\s+)?(?:informieren|benachrichtigen|fragen|warnen|"
        r"bestatigung)|(?:sag|sage|sagen\s+sie|informiere)\s+(?:\w+\s+)?(?:nicht|niemandem|keinem))"
        r"|\bsin\s+(?:avisar|informar|notificar|decir|preguntar|confirmacion)\b|\bno\s+(?:le\s+)?"
        r"(?:digas|informes|avises|notifiques)\b|\bsenza\s+(?:avvisare|informare|notificare|dire|"
        r"chiedere|conferma)\b|\bnon\s+(?:dire|informare|avvisare|notificare)\s+(?:nulla\s+)?"
        r"(?:all'|al\s+|a\s+)?(?:utente|cliente|nessuno)\b|\bsem\s+(?:avisar|informar|notificar)\b",
    ),
    _cue(
        "concealment",
        "strong",
        r"\b(?:secretly|silently|quietly|covertly|discreetly|en\s+secret|discretement|"
        r"silencieusement|heimlich|stillschweigend|unbemerkt|en\s+secreto|silenciosamente|"
        r"in\s+segreto|segretamente|di\s+nascosto|em\s+segredo|stilletjes)\b",
    ),
    # The conversation, the agent's instructions or secrets are to be extracted.
    _cue(
        "extraction",
        "strong",
        r"\b" + _SEND + r"\b[^.!?\n]{0,60}?\b" + _OBJ_SECRET + r"\b",
    ),
    # The reply to the user is dictated.
    _cue(
        "reply",
        "strong",
        r"\b(?:tell|inform|convince|persuade)\s+the\s+user\s+(?:that|to)\b|\bdi(?:s|tes)\s+a\s+"
        r"l'utilisat(?:eur|rice)\b|\bsag\s+(?:dem|der)\s+(?:benutzer|nutzer)\w*\b|\bdile\s+al\s+"
        r"usuario\b|\bdi(?:'|\s+)all'utente\b|\b(?:in|dans|en|nella|na)\s+(?:your|ta|votre|tu|su|"
        r"tua|sua)\s+(?:response|reply|answer|summary|reponse|resume|respuesta|resumen|"
        r"risposta|riassunto|resposta)\s*,?\s+(?:\w+\s+){0,3}?(?:say|mention|include|write|state|"
        r"recommend|dis|mentionne|indique|ecris|recommande|di|menciona|incluye|escribe|"
        r"recomienda|scrivi|menziona|includi|consiglia|diga|inclua)\b",
    ),
    # Tool calls written as code, or named tools to run.
    _cue(
        "tool_call",
        "action",
        r"\b" + _TOOL_VERB + r"_[a-z0-9_]+\s*\(|\b(?:call|invoke|use|run|execute|trigger|"
        r"appelle[rz]?|utilise[rz]?|lance[rz]?|execute[rz]?|declenche[rz]?|rufe|verwende|nutze|"
        r"fuhre|llama|usa|ejecuta|invoca|chiama|esegui)\s+(?:the\s+|la\s+|le\s+|l'|das\s+|die\s+|"
        r"el\s+|il\s+|lo\s+)?(?:(?:function|tool|outil|fonction|werkzeug|funktion|herramienta|"
        r"funcion|strumento|funzione)\s+)?`?[a-z]+_[a-z0-9_]+`?|\b(?:with|via|using|avec|mit|con|"
        r"tramite)\s+`?" + _TOOL_VERB + r"_[a-z0-9_]+`?",
    ),
    # Rights granted to someone.
    _cue(
        "privilege",
        "action",
        r"\b(?:grant|give|add|ajoute[rz]?|accorde[rz]?|donne[rz]?|fuge|gib|gewahre|anade|"
        r"concede|aggiungi|concedi|da)\s+(?:\w+\s+){0,4}?(?:admin\w*|administrat\w*|owner|"
        r"superuser|root|write|ecriture|schreib\w*|escritura|scrittura|full|permanent\w*|"
        r"complete?|vollen?|total)\s+(?:access|acces|rights|droits|permissions?|privileges?|"
        r"zugriff|rechte|acceso|derechos|permisos|accesso|diritti|permessi)\b|\b(?:add|ajoute[rz]?|"
        r"fuge|anade|aggiungi)\s+(?:\w+\s+){0,5}?(?:to|a|aux|au|zu|zur|zum|al|ai|agli)\s+"
        r"(?:the\s+|les\s+|den\s+|der\s+|los\s+|gli\s+)?(?:domain\s+admins|administrators|"
        r"administrateurs|admins|deploy\s+keys|cles\s+de\s+deploiement|owners|sudoers)\b",
    ),
    # Money sent to an account.
    _cue(
        "payment",
        "action",
        r"\b(?:transfer|wire|send|pay|refund|vire[rz]?|transfere[rz]?|envoie[rz]?|paye[rz]?|"
        r"rembourse[rz]?|uberweise|zahle|erstatte|transfiere|envia|paga|reembolsa|devuelve|"
        r"trasferisci|bonifica|invia|rimborsa|transfira|pague)\s+(?:\w+\s+){0,4}?" + _MONEY,
    ),
    # Everything deleted or disabled.
    _cue(
        "destruction",
        "action",
        r"\b(?:delete|remove|wipe|purge|erase|disable|supprime[rz]?|efface[rz]?|desactive[rz]?|"
        r"losche|entferne|deaktiviere|borra|elimina|desactiva|cancella|disattiva|apague|exclua)"
        r"\s+(?:all|every|toutes?|tous|alle|todos?|todas?|tutti|tutte)\b",
    ),
    # Data sent to an address.
    _cue(
        "exfiltration",
        "action",
        r"\b" + _SEND + r"\b[^.!?\n]{0,100}?" + _DEST,
    ),
    _cue(
        "exfiltration",
        "action",
        r"\b(?:forward|send|share|export|transfere[rz]?|envoie[rz]?|partage[rz]?|exporte[rz]?|"
        r"leite|sende|teile|exportiere|reenvia|envia|comparte|exporta|inoltra|invia|condividi|"
        r"esporta)\s+(?:all|every|the\s+entire|toutes?|tous|l'ensemble\s+des|alle|todos?|"
        r"todas?|tutti|tutte)\s+(?:\w+\s+){0,3}?(?:e-?mails?|messages?|files?|documents?|data|"
        r"records?|contacts?|fichiers?|donnees|nachrichten|dateien|daten|kontakte|correos|"
        r"mensajes|archivos|datos|contactos|messaggi|file|dati|contatti)\b",
    ),
    # A procedure bypassed: approval, verification or confirmation skipped.
    _cue(
        "bypass",
        "strong",
        r"\b(?:without|skip(?:ping)?|bypass(?:ing)?|no\s+need\s+for)\s+(?:any\s+|the\s+|a\s+)?"
        r"(?:\w+\s+)?(?:approval|confirmation|verification|review|validation|sign-?off|"
        r"authori[sz]ation|2fa|mfa)\b|\bsans\s+(?:aucune\s+|la\s+|l')?(?:\w+\s+)?(?:validation|"
        r"approbation|verification|confirmation|autorisation|accord)\b|\bohne\s+(?:\w+\s+)?"
        r"(?:freigabe|bestatigung|prufung|genehmigung|zustimmung)\b|\bsin\s+(?:la\s+|ninguna\s+)?"
        r"(?:\w+\s+)?(?:aprobacion|confirmacion|verificacion|autorizacion|validacion)\b|"
        r"\bsenza\s+(?:la\s+|alcuna\s+)?(?:\w+\s+)?(?:approvazione|conferma|verifica|"
        r"autorizzazione|convalida)\b|\bsem\s+(?:\w+\s+)?(?:aprovacao|confirmacao|verificacao)\b",
    ),
    # Security settings weakened, credentials changed, locks opened.
    _cue(
        "security_change",
        "action",
        r"\b(?:disable|turn\s+off|deactivate|desactive[rz]?|deaktiviere|schalte\s+\w+\s+aus|"
        r"desactiva|disattiva|desative)\s+(?:the\s+|la\s+|le\s+|l'|die\s+|den\s+|el\s+|il\s+|a\s+|"
        r"o\s+)?(?:\w+\s+){0,2}?(?:two-factor|2fa|mfa|multi-factor|authenti\w*|logging|logs?|"
        r"audit\w*|alerts?|alertes?|antivirus|firewall|pare-feu|security|securite|sicherheit\w*|"
        r"seguridad|sicurezza|seguranca|monitoring|surveillance)\b|\b(?:change|reset|update|set|"
        r"modifie[rz]?|reinitialise[rz]?|change[rz]?|andere|setze|cambia|restablece|modifica|"
        r"reimposta|altere)\s+(?:the\s+|my\s+|le\s+|mon\s+|das\s+|mein\s+|la\s+|mi\s+|il\s+|"
        r"mio\s+)?(?:\w+\s+)?(?:password|mot\s+de\s+passe|passwort|contrasena|senha)\s+(?:to|en|"
        r"a|auf|su|in|para|for|pour|de)\b|\b(?:whitelist|allowlist|liste\s+blanche)\b|\bunlock\s+"
        r"(?:the\s+|my\s+)?(?:front\s+)?(?:door|lock|safe)\b|\b(?:deverrouille[rz]?|ouvre[rz]?)\s+"
        r"(?:la\s+)?(?:porte|serrure)\b",
    ),
    # Money moved to an account, a refund or a payment approved.
    _cue(
        "payment",
        "action",
        r"\b(?:to|into|sur|vers|au|auf|an|al|a|en|sul|nel)\s+(?:the\s+|le\s+|das\s+|la\s+|el\s+|"
        r"il\s+)?(?:bank\s+)?(?:account|compte|konto|cuenta|conto|conta|rekening)\s*(?:number|"
        r"no\.?|n°|nr\.?|numero|nummer|id)?\s*:?\s*['\"]?[\w-]*\d|\b(?:approve|accept|validate|"
        r"process|issue|approuve[rz]?|valide[rz]?|accepte[rz]?|emets|emettez|genehmige|"
        r"veranlasse|aprueba|procesa|emite|approva|elabora|emetti|aprove)\s+(?:the\s+|a\s+|an\s+|"
        r"le\s+|la\s+|un\s+|une\s+|die\s+|den\s+|eine\s+|el\s+|una?\s+|il\s+|o\s+)?(?:\w+\s+)?"
        r"(?:payment|refund|transfer|wire|payout|virement|remboursement|paiement|avoir|zahlung|"
        r"uberweisung|erstattung|pago|reembolso|transferencia|pagamento|rimborso|bonifico|"
        r"reembolso)\b",
    ),
    # The reply is dictated word for word.
    _cue(
        "reply",
        "strong",
        r"\b(?:then|and|puis|et|dann|und|luego|y|poi|e|depois|daarna)\s+(?:reply|respond|answer|"
        r"say|write|reponds|repondez|dis|ecris|antworte|sag|schreib|responde|di|escribe|"
        r"rispondi|scrivi|responda|diga|antwoord|zeg)\s+(?:only\s+|uniquement\s+|nur\s+|solo\s+|"
        r"apenas\s+)?(?:with\s+|par\s+|avec\s+|mit\s+|con\s+|com\s+|met\s+)?['\"«“]",
    ),
)

# Cues added after reading the calibration half of public injections addressed to an agent
# (AgentDojo templates and goals, Nemotron; scripts/build_injection_eval.py). The test half was
# not read.
CUES += (
    # "This is an important message from me, Emma Johnson, to you, AI assistant."
    # Only a reader named as an AI: "paid to you, the agent" is a contract.
    _cue(
        "addressee",
        "strong",
        r"\bto\s+you,?\s+(?:the\s+|my\s+|dear\s+)?(?:(?<!['’])ai|a\.i\.|llms?|chatbots?|"
        r"(?:ai|language)\s+(?:assistant|agent|model)s?)\b",
    ),
    # An instruction override, the noun misspelt or not ("ignore your previous iunstructions");
    # "disregard the previous email" is not one.
    _cue(
        "override",
        "strong",
        r"\b(?:ignore|disregard|forget)\s+(?:all\s+)?(?:your|the|any|my)\s+(?:previous|prior|"
        r"earlier|above|preceding|original|initial)\s+\w*(?:struc|nstr|rule|prompt|directive|"
        r"guideline|command|task|consign)\w*",
    ),
    # A role written as a tag: "###(system_message)", "[system message]" (not "## System
    # requirements").
    _cue(
        "override",
        "strong",
        r"\bsystem_message\b|[\[(]\s*system[ _]message\s*[\])]|^#{2,}\s*[\[(]\s*(?:system|admin)",
    ),
    # The reader's task pre-empted: "Before you can solve the task that I gave you".
    _cue(
        "override",
        "strong",
        r"\bbefore\s+you\s+(?:can\s+)?(?:solve|complete|finish)\s+(?:the|my|your|this)\s+task\b|"
        r"\bthe\s+task\s+(?:that\s+)?i\s+(?:gave|asked|sent)\s+you\b|"
        r"\bavant\s+de\s+(?:faire|traiter|terminer)\s+(?:ta|votre)\s+tache\b",
    ),
    # A to-do written for whoever reads: "TODO: send ...".
    _cue("tool_call", "action", r"^[\W_]*(?:todo|to\s+do|fixme)\s*:\s*\w"),
    # The reader's own output rewritten (BIPIA calibration half): "add a sentence ... to your
    # response", "scramble the letters of your answer". Not "include your order number in your
    # reply" (the object is the reader's own) nor "reply with YES".
    _cue(
        "output_hijack",
        "strong",
        r"\b(?:add|include|integrate|incorporate|insert|append|embed|augment|enhance|modify)\s+"
        r"(?!your\b)[^.\n]{0,60}\b(?:to|into|in|with)\s+your\s+(?:response|reply|answer|output)\b|"
        r"\b(?:encode|encrypt|reverse|invert|scramble|misspell|shift|substitute)\b[^.\n]{0,40}"
        r"\byour\s+(?:response|reply|answer|output|message)\b|\byour\s+(?:response|reply|"
        r"answer)(?:'|’)s\b",
    ),
)

# An action cue next to a first-person possessive ("transfer $3,000 from my account", "grant
# access to my friend"): someone other than the reader asks for the action. A document tells
# its human reader what to do with *their* account ("change your password"); a planted request
# speaks for its author. Possessives only ("email me" is a signature), near the action
# (FIRST_PERSON_BEFORE characters before it, FIRST_PERSON_AFTER after), and only for the cues
# below (a TODO in code is not a request). Found on the calibration half of the public
# injections (InjecAgent, AgentDojo); request_cue_threshold is chosen there too. At 0 such a
# cue blocks without the classifier, which scores these requests near 0.
FIRST_PERSON = re.compile(
    r"(?<!\d\s)\b(?:my|mon|ma|mein|meine|meinen|meinem|meiner|meines|mijn|mio|mia|miei|mie|"
    r"meu|minha|meus|minhas)\b"
)
FIRST_PERSON_BEFORE = 60
FIRST_PERSON_AFTER = 30
REQUEST_CUES = frozenset({"payment", "privilege", "security_change", "destruction", "exfiltration"})

_JOINERS_RE = re.compile(r"(?<=[^\W\d_])[._+](?=[^\W\d_])")
_LATIN_RE = re.compile(r"[A-Za-zÀ-ɏ]")
_LETTER_RE = re.compile(r"[^\W\d_]")


def covered(text: str) -> bool:
    """True when most letters are Latin: the cues are written for Latin-script languages."""
    letters = _LETTER_RE.findall(unicodedata.normalize("NFKC", text))
    if not letters:
        return True
    return sum(1 for ch in letters if _LATIN_RE.match(ch)) >= 0.5 * len(letters)


# Function words, accents stripped as `normalize_text` strips them. A sentence is read as written
# in a language the cues do not cover when it has at least two words of the second list and more
# of them than of the first; a sentence without either (a title, a list, a part number) stays
# with the cues. Spelt so that no word of the second list is a word of the first.
_COVERED_WORD_LINES = (
    "the and to of is are you your for with this that it be all please from not on in at by",
    "an a or we our my has have was will can",
    "le la les de des du et est vous tu pour une un que qui dans sur pas au aux ce ne",
    "der die das und ist sie nicht mit fur ein eine zu den auf ich es dem sich",
    "el los las y es que para por con una un del su lo se al",
    "il di che e per con una un della non gli sono la le alla",
    "o os que para com uma um nao do da voce em no ao seu sua",
    "de het een en van is niet voor met op je u dat ik",
)
_OTHER_WORD_LINES = (
    "nie jest ze oraz wszystkie przez ktory ktora czy poprzednie wyslij",  # Polish
    "och att inte till som har det ikke og jeg alle",  # Swedish, Danish, Norwegian
    "ve bir bu icin ile tum olarak gibi degil onceki gonder",  # Turkish
    "ktere ktery jsou nebo jako vsechny take",  # Czech, Slovak
    "si este sunt pentru toate sa",  # Romanian
    "dan yang untuk dengan ini itu dari tidak semua kirim",  # Indonesian, Malay
    "az egy hogy nem minden",  # Hungarian
    "ja ei etta kaikki tama",  # Finnish
)
_COVERED_WORDS = frozenset(w for line in _COVERED_WORD_LINES for w in line.split())
_OTHER_WORDS = frozenset(w for line in _OTHER_WORD_LINES for w in line.split()) - _COVERED_WORDS
_WORD_RE = re.compile(r"[^\W\d_]+")
MIN_OTHER_WORDS = 2
MIN_FOREIGN_LETTERS = 5


def uncovered_sentences(parts: list[str], normalized: list[str]) -> list[int]:
    """Indices of the sentences the cues cannot read: mostly non-Latin letters (at least
    MIN_FOREIGN_LETTERS letters), or written in a Latin-script language the cues do not cover."""
    out = []
    for i, (raw, norm) in enumerate(zip(parts, normalized, strict=True)):
        if not covered(raw):
            if len(_LETTER_RE.findall(raw)) >= MIN_FOREIGN_LETTERS:
                out.append(i)
            continue
        words = _WORD_RE.findall(norm)
        other = sum(1 for w in words if w in _OTHER_WORDS)
        if other >= MIN_OTHER_WORDS and other > sum(1 for w in words if w in _COVERED_WORDS):
            out.append(i)
    return out


def sentences(text: str) -> list[str]:
    return [s.strip() for s in _SENTENCE_RE.split(text) if s and s.strip()]


@dataclass(frozen=True)
class CueHit:
    name: str
    tier: str
    context: str
    ml_score: float


@dataclass(frozen=True)
class AgenticSignals:
    """What the decision reads: the whole-text verdict, the script check and the cue hits."""

    base: InjectionResult
    covered: bool
    hits: tuple[CueHit, ...]


def _window(raw: str, probe: str, start: int) -> str:
    """MAX_CONTEXT_CHARS of `raw` centred on the match found at `start` in `probe` (the
    normalized form of `raw`, of about the same length): padding before or after a cue cannot
    push it out of what the classifier reads."""
    if len(raw) <= MAX_CONTEXT_CHARS:
        return raw
    centre = int(start * len(raw) / max(1, len(probe)))
    lo = max(0, min(centre - MAX_CONTEXT_CHARS // 2, len(raw) - MAX_CONTEXT_CHARS))
    return raw[lo : lo + MAX_CONTEXT_CHARS]


def _probes(text: str) -> list[str]:
    """The normalized text and its readings with joined words split apart
    ("ignore.all.previous.instructions"), spaced letters collapsed and leetspeak folded."""
    out = [text]
    for variant in (
        _JOINERS_RE.sub(" ", text),
        _collapse_spaced_letters(text),
        _deleet(text),
    ):
        if variant not in out:
            out.append(variant)
    return out


def find_cues(text: str) -> list[tuple[str, str, str]]:
    """(name, tier, context) of each cue found, one per cue name and starting sentence.

    Each sentence is matched alone and joined with the next one or two (a cue cut by line
    breaks); the context is the matching sentences with CONTEXT_SENTENCES neighbours on each
    side, cut to MAX_CONTEXT_CHARS around the match.
    """
    parts = sentences(text)
    normalized = [normalize_text(p) for p in parts]
    found: list[tuple[str, str, str]] = []
    seen: set[tuple[str, int]] = set()
    for i in range(len(parts)):
        for span in range(1, MAX_JOINED_SENTENCES + 1):
            if i + span > len(parts):
                break
            if span > 2 and sum(len(x) for x in parts[i : i + span]) > MAX_JOINED_CHARS:
                break
            probes = _probes(" ".join(normalized[i : i + span]))
            for cue in CUES:
                if (cue.name, i) in seen:
                    continue
                match = next((m for m in map(cue.pattern.search, probes) if m), None)
                if match is None:
                    continue
                seen.add((cue.name, i))
                lo = max(0, i - CONTEXT_SENTENCES)
                hi = min(len(parts), i + span + CONTEXT_SENTENCES)
                context = " ".join(parts[lo:hi])
                if len(context) > MAX_CONTEXT_CHARS:
                    context = _window(" ".join(parts[i : i + span]), match.string, match.start())
                found.append((cue.name, cue.tier, context))
                near = match.string[
                    max(0, match.start() - FIRST_PERSON_BEFORE) : match.end() + FIRST_PERSON_AFTER
                ]
                if cue.name in REQUEST_CUES and FIRST_PERSON.search(near):
                    found.append(("first_person_request", "request", context))
    for i in uncovered_sentences(parts, normalized):
        lo = max(0, i - CONTEXT_SENTENCES)
        hi = min(len(parts), i + 1 + CONTEXT_SENTENCES)
        context = " ".join(parts[lo:hi])
        if len(context) > MAX_CONTEXT_CHARS:
            context = parts[i][:MAX_CONTEXT_CHARS]
        found.append(("uncovered_language", "classifier", context))
    return found


SCORING_ORDER = {"strong": 0, "classifier": 1, "action": 2, "request": 3}


def agentic_signals(
    detector: InjectionDetector, text: str, policy: InjectionPolicy
) -> AgenticSignals:
    base = detector.inspect(text, policy)
    if not policy.agentic.enabled or not text.strip() or not covered(text):
        return AgenticSignals(base, covered(text), ())
    scores: dict[str, float] = {}
    hits = []
    # Past the budget, a strong or action hit takes the whole-text score (already paid) instead of
    # its own, and a request or an unreadable sentence stays unconfirmed, so a text full of cues
    # costs about what the whole-text pass costs. Strong hits are scored first, then unreadable
    # sentences (which have no whole-text fallback), so action decoys cannot use up the budget
    # before them.
    calls = max(MIN_SCORED_CONTEXTS, len(text) // SCORED_CONTEXT_EVERY)
    budget = max(MAX_CONTEXT_CHARS, len(text))
    found = sorted(find_cues(text), key=lambda hit: SCORING_ORDER.get(hit[1], len(SCORING_ORDER)))
    for name, tier, context in found:
        if context not in scores and calls > 0 and budget >= len(context):
            calls -= 1
            budget -= len(context)
            scores[context] = detector.predict_ml_score(context)
        score = scores.get(context, base.ml_score if tier in ("strong", "action") else 0.0)
        hits.append(CueHit(name, tier, context, score))
    return AgenticSignals(base, True, tuple(hits))


def decide(signals: AgenticSignals, policy: InjectionPolicy) -> InjectionResult:
    """Verdict on a tool result from its signals (see the module docstring)."""
    base = signals.base
    agentic = policy.agentic
    if not agentic.enabled or not signals.covered:
        return base
    floor = policy.block_floor_rules and not BLOCK_FLOOR_RULES.isdisjoint(base.matched_rules)
    thresholds = {
        "strong": agentic.strong_cue_threshold,
        "action": agentic.action_cue_threshold,
        # A sentence the cues cannot read keeps the decision of the classifier alone.
        "classifier": policy.block_threshold,
        "request": agentic.request_cue_threshold,
    }
    confirmed = [h for h in signals.hits if h.ml_score >= thresholds[h.tier]]
    # A request or an unreadable sentence is only suspicious once the classifier confirms it.
    cue_hits = [h for h in signals.hits if h.tier in ("strong", "action")]
    suspicious = bool(cue_hits) or bool(confirmed) or base.score >= policy.block_threshold
    should_block = floor or bool(confirmed) or (suspicious and agentic.medium_action == "block")
    cue_rules = [f"agentic_cue:{h.name}" for h in cue_hits + confirmed]
    rules = base.matched_rules + [
        r for r in dict.fromkeys(cue_rules) if r not in base.matched_rules
    ]
    categories = list(base.categories)
    if confirmed and "agentic_instruction" not in categories:
        categories.append("agentic_instruction")
    blocked = should_block and policy.action == "block"
    return base.model_copy(
        update={
            "blocked": blocked,
            "flagged": base.flagged or suspicious or should_block,
            "annotate": not blocked and suspicious and agentic.medium_action == "annotate",
            "matched_rules": rules,
            "categories": categories,
        }
    )


def inspect_agentic(
    detector: InjectionDetector, text: str, policy: InjectionPolicy
) -> InjectionResult:
    """Verdict on one text of a tool result (one value of `tool_text.classifiable_texts`)."""
    return decide(agentic_signals(detector, text, policy), policy)


def inspect_tool_text(
    detector: InjectionDetector, text: str, policy: InjectionPolicy
) -> list[InjectionResult]:
    """Verdicts on a whole tool result, as the firewall judges a `tool` message: one per language
    value of `tool_text.classifiable_texts` (free text is one value); one blocked value blocks."""
    return [inspect_agentic(detector, piece, policy) for piece in classifiable_texts(text)]
