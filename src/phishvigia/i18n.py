"""Every text a person reads, in Spanish and English."""

from __future__ import annotations

TEXTS: dict[str, dict[str, str]] = {
    "es": {
        "title": "Dominios que imitan a {brand}",
        "level.high": "Riesgo alto", "level.medium": "Riesgo medio", "level.low": "Riesgo bajo",
        "kind.lookalike": "Usa letras que se parecen a las de tu dominio",
        "kind.subdomain": "Esconde tu marca dentro de la dirección de otro",
        "kind.keyword": "Tu marca con una palabra añadida",
        "kind.certificate": "Contiene tu marca y aparece en certificados web",
        "kind.recent": "Contiene tu marca y apareció entre los dominios nuevos",
        "kind.typo": "Tu dominio con un error de escritura",
        "kind.hyphen": "Tu dominio con un guion cambiado",
        "kind.tld": "Tu nombre con otra terminación",
        "kind.bitflip": "Se diferencia de tu dominio en un carácter",
        "reason.age_30d": "Registrado hace 30 días o menos",
        "reason.age_180d": "Registrado hace menos de 6 meses",
        "reason.age_old": "Registrado hace más de 5 años",
        "reason.mail": "Puede recibir correo",
        "reason.web": "Tiene una web activa",
        "reason.login_form": "Pide una contraseña",
        "reason.mentions_brand": "La web menciona tu marca",
        "reason.parked": "Parece aparcado o en venta",
        "reason.to_official": "Redirige a tu web: puede ser tuyo o un señuelo",
        "event.new": "Dominio nuevo", "event.mail_enabled": "Ahora puede recibir correo",
        "event.login_appeared": "Ahora pide una contraseña",
        "event.level_up": "Subió de riesgo", "event.gone": "Ya no existe",
        "source.dns": "DNS", "source.certificates": "Certificados (crt.sh)",
        "source.new_domains": "Dominios nuevos (hagezi/nrd)",
        "source.rdap": "Datos de registro (RDAP)", "source.web": "Revisión de la web",
        "status.ok": "correcto", "status.partial": "incompleto", "status.failed": "no respondió",
        "status.off": "desactivado", "status.skipped": "omitido: la marca es muy corta",
        "summary.none": "No se encontró ningún dominio registrado que imite a tu marca.",
        "summary.checked": "{n} nombres revisados el {day}.",
        "incomplete": "Resultado incompleto. Puede haber dominios que no aparecen aquí.",
        "news": "Novedades desde la revisión anterior", "news.none": "Sin novedades.",
        "found": "Dominios encontrados", "sources": "Fuentes consultadas",
        "created": "Registrado", "registrar": "Registrador", "first_seen": "Visto por primera vez",
        "page_title": "Título de la web", "unknown": "no disponible",
        "advice": "Qué hacer",
        "advice.1": "No abras estos dominios en tu equipo de trabajo ni escribas datos en ellos.",
        "advice.2": "Si alguno es tuyo, añádelo a «owned». Si lo revisaste y es legítimo, "
        "añádelo a «ignore».",
        "advice.3": "Para denunciar uno, ejecuta: phishvigia takedown DOMINIO",
        "advice.4": "Si ya engañó a alguien, avisa a tus clientes por tus canales oficiales.",
        "disclaimer": "La puntuación es una señal para revisar, no una prueba de fraude. "
        "Un dominio parecido puede ser de una empresa legítima.",
        "demo": "Datos ficticios de demostración.",
        "alert.title": "PhishVigia: {n} avisos sobre {brand}",
        "alert.title.one": "PhishVigia: 1 aviso sobre {brand}",
        "alert.more": "y {n} más en el informe",
        "alert.test": "PhishVigia: los avisos de {brand} funcionan.",
        "cli.progress.dns": "Consultando DNS", "cli.progress.certificates": "Buscando certificados",
        "cli.progress.new_domains": "Revisando dominios nuevos",
        "cli.progress.rdap": "Consultando fechas de registro",
        "cli.progress.web": "Revisando webs",
        "cli.report": "Informe: {path}",
        "cli.sent": "Aviso enviado por {channel}.",
        "cli.unsent": "No se pudo avisar por {channel}: {error}. Se intentará en la próxima.",
        "cli.dns_error": "No se pudo comprobar {domain}. Revisa que esté bien escrito y que haya "
        "conexión. No se cambió ningún dato.",
        "cli.created": "Configuración creada en {path}. Ahora ejecuta: phishvigia scan",
        "cli.exists": "{path} ya existe. No se cambió.",
        "cli.next": "Próxima revisión en {hours} h.",
        "cli.no_channels": "No hay ningún canal de aviso configurado.",
        "cli.not_found": "{domain} no está en los resultados guardados. Ejecuta antes un scan.",
        "takedown.to": "Enviar a: {email}",
        "takedown.nomail": "No se encontró correo de denuncias. Búscalo en la web del "
        "registrador o en el WHOIS de la terminación del dominio.",
        "takedown.review": "Revisa el texto, borra lo que no sea cierto y adjunta capturas. "
        "PhishVigia no lo envía.",
        "takedown.subject": "Asunto: Denuncia de abuso: {domain} suplanta a {brand}",
        "takedown.body": "Hola:\n\nRepresento a {brand}, cuyo sitio oficial es {official}. "
        "Sospechamos que el dominio {domain} se usa para suplantar nuestra marca.\n\n"
        "Lo observado el {day}:\n{facts}\n\nPedimos que revisen el dominio y, si se confirma el "
        "abuso, que lo suspendan según sus condiciones de uso.\n\nGracias.\n[Nombre, cargo y "
        "teléfono]",
    },
    "en": {
        "title": "Domains impersonating {brand}",
        "level.high": "High risk", "level.medium": "Medium risk", "level.low": "Low risk",
        "kind.lookalike": "Uses letters that look like the ones in your domain",
        "kind.subdomain": "Hides your brand inside someone else's address",
        "kind.keyword": "Your brand with a word added",
        "kind.certificate": "Contains your brand and appears in web certificates",
        "kind.recent": "Contains your brand and appeared among new domains",
        "kind.typo": "Your domain with a typing mistake",
        "kind.hyphen": "Your domain with a hyphen changed",
        "kind.tld": "Your name with another ending",
        "kind.bitflip": "One character away from your domain",
        "reason.age_30d": "Registered in the last 30 days",
        "reason.age_180d": "Registered less than 6 months ago",
        "reason.age_old": "Registered more than 5 years ago",
        "reason.mail": "Can receive email",
        "reason.web": "Has a live website",
        "reason.login_form": "Asks for a password",
        "reason.mentions_brand": "The website mentions your brand",
        "reason.parked": "Looks parked or for sale",
        "reason.to_official": "Redirects to your site: may be yours or a decoy",
        "event.new": "New domain", "event.mail_enabled": "Can now receive email",
        "event.login_appeared": "Now asks for a password",
        "event.level_up": "Risk went up", "event.gone": "No longer exists",
        "source.dns": "DNS", "source.certificates": "Certificates (crt.sh)",
        "source.new_domains": "New domains (hagezi/nrd)",
        "source.rdap": "Registration data (RDAP)", "source.web": "Website check",
        "status.ok": "ok", "status.partial": "incomplete", "status.failed": "did not answer",
        "status.off": "turned off", "status.skipped": "skipped: the brand is too short",
        "summary.none": "No registered domain impersonating your brand was found.",
        "summary.checked": "{n} names checked on {day}.",
        "incomplete": "Incomplete result. There may be domains that are not listed here.",
        "news": "Changes since the previous scan", "news.none": "No changes.",
        "found": "Domains found", "sources": "Sources consulted",
        "created": "Registered", "registrar": "Registrar", "first_seen": "First seen",
        "page_title": "Page title", "unknown": "not available",
        "advice": "What to do",
        "advice.1": "Do not open these domains on a work computer or type any data into them.",
        "advice.2": "If one is yours, add it to “owned”. If you reviewed it and it is legitimate, "
        "add it to “ignore”.",
        "advice.3": "To report one, run: phishvigia takedown DOMAIN",
        "advice.4": "If it already fooled someone, warn your customers on your official channels.",
        "disclaimer": "The score is a reason to look closer, not proof of fraud. "
        "A similar domain can belong to a legitimate company.",
        "demo": "Fictional demonstration data.",
        "alert.title": "PhishVigia: {n} alerts about {brand}",
        "alert.title.one": "PhishVigia: 1 alert about {brand}",
        "alert.more": "and {n} more in the report",
        "alert.test": "PhishVigia: alerts for {brand} work.",
        "cli.progress.dns": "Querying DNS", "cli.progress.certificates": "Searching certificates",
        "cli.progress.new_domains": "Searching new domains",
        "cli.progress.rdap": "Looking up registration dates",
        "cli.progress.web": "Checking websites",
        "cli.report": "Report: {path}",
        "cli.sent": "Alert sent through {channel}.",
        "cli.unsent": "Could not alert through {channel}: {error}. Will retry on the next scan.",
        "cli.dns_error": "Could not check {domain}. Make sure it is spelled correctly and that "
        "you are online. No data was changed.",
        "cli.created": "Configuration created at {path}. Now run: phishvigia scan",
        "cli.exists": "{path} already exists. It was not changed.",
        "cli.next": "Next scan in {hours} h.",
        "cli.no_channels": "No alert channel is configured.",
        "cli.not_found": "{domain} is not in the saved results. Run a scan first.",
        "takedown.to": "Send to: {email}",
        "takedown.nomail": "No abuse contact was found. Look for it on the registrar's website "
        "or in the WHOIS of the domain's registry.",
        "takedown.review": "Review the text, delete anything that is not true and attach "
        "screenshots. PhishVigia does not send it.",
        "takedown.subject": "Subject: Abuse report: {domain} impersonates {brand}",
        "takedown.body": "Hello,\n\nI represent {brand}, whose official site is {official}. "
        "We suspect that the domain {domain} is being used to impersonate our brand.\n\n"
        "Observed on {day}:\n{facts}\n\nPlease review the domain and, if the abuse is confirmed, "
        "suspend it under your terms of use.\n\nThank you.\n[Name, role and phone]",
    },
}  # fmt: skip


class Translator:
    def __init__(self, language: str):
        self.language = language
        self._texts = TEXTS[language]

    def __call__(self, key: str, **values: object) -> str:
        return self._texts[key].format(**values)

    def reason(self, code: str) -> str:
        """A score reason: either a technique or an observed signal."""
        return self._texts.get(f"kind.{code}") or self._texts[f"reason.{code}"]
