# PhishVigia

[English](README.md) | **Español**

PhishVigia busca dominios que imitan a tu marca, los vigila y te avisa cuando aparece uno
nuevo o cuando uno conocido se vuelve más peligroso. Explica cada resultado en español o en
inglés, sin jerga, para que lo entienda quien dirige el negocio.

![Informe de demostración con datos ficticios](docs/report-es.png)

> Versión 0.1, alfa. Funciona, pero las opciones todavía pueden cambiar.

## Pruébalo

Necesitas Python 3.11 o posterior.

```bash
pip install git+https://github.com/gurexdev/phishvigia
phishvigia demo                  # informe de ejemplo, sin conexión
phishvigia scan tuempresa.com    # revisión real
```

El informe queda en `phishvigia-data/tuempresa.com/report.html`, junto con las versiones JSON y
CSV.

## Cómo funciona

```mermaid
flowchart LR
    A[Tu dominio] --> B[Genera imitaciones<br>letras parecidas, errores,<br>palabras, terminaciones]
    A --> C[Busca tu marca en<br>certificados públicos y<br>dominios de esta semana]
    B --> D[¿Existe?<br>DNS]
    C --> D
    D --> E[¿Desde cuándo?<br>RDAP]
    E --> F[¿Qué muestra?<br>Web]
    F --> G[Puntuación<br>con motivos]
    G --> H[Informe]
    G --> I[Aviso si hay<br>novedades]
```

La puntuación va de 0 a 100 y siempre muestra qué sumó y qué restó puntos. Es una señal para
revisar, no una prueba de fraude: un dominio parecido puede ser de una empresa legítima.

## Vigilancia continua

```bash
phishvigia init tuempresa.com --name "Tu Empresa"   # crea phishvigia.toml
phishvigia watch --every 24
```

También puedes ejecutar `phishvigia scan` con cron, el Programador de tareas de Windows o
[GitHub Actions](examples/github-actions.yml), que no necesita servidor. En ese caso usa un
repositorio **privado**, porque guarda tus resultados.

### Avisos

Se activan con variables de entorno. Comprueba que llegan con `phishvigia test-alerts`.

| Canal | Variables |
|---|---|
| Telegram | `PHISHVIGIA_TELEGRAM_TOKEN`, `PHISHVIGIA_TELEGRAM_CHAT` |
| Slack, Discord o compatible | `PHISHVIGIA_WEBHOOK_URL` |
| Correo | `PHISHVIGIA_SMTP_HOST`, `PHISHVIGIA_EMAIL_TO` y, si hacen falta, `PHISHVIGIA_SMTP_PORT` (587), `PHISHVIGIA_SMTP_USER`, `PHISHVIGIA_SMTP_PASSWORD`, `PHISHVIGIA_EMAIL_FROM` |

Un aviso que no se pudo enviar se reintenta en la siguiente revisión.

### Denunciar un dominio

```bash
phishvigia takedown dominio-falso.com
```

Prepara el texto de la denuncia y, si es público, muestra el correo del registrador. No envía
nada: lo revisas y lo mandas tú.

## Configuración

`phishvigia init` crea un `phishvigia.toml` comentado. Lo más útil:

- `owned`: otros dominios tuyos.
- `ignore`: dominios que ya revisaste y son legítimos.
- `keywords`: otros nombres de tu marca para buscar en certificados y dominios nuevos (5 letras o más).
- `alert_min_level`: desde qué nivel avisar.

## Límites

- No encuentra todo. La lista de dominios nuevos cubre los últimos 7 días y crt.sh solo busca
  nombres que empiezan por tu marca. Un dominio más antiguo, como `mi-tumarca.shop`, puede no
  aparecer la primera vez. Por eso conviene la vigilancia diaria.
- Cada revisión descarga unos 55 MB por la lista de dominios nuevos. Se desactiva con
  `new_domains = false`.
- crt.sh es un servicio gratuito que a veces no responde. Cuando una fuente falla, el informe
  dice que el resultado está incompleto.
- Muchos países, entre ellos varios de Latinoamérica, no publican la fecha de registro por RDAP.
- No ejecuta JavaScript, así que no ve los formularios que una página crea después de cargar.

## Privacidad y seguridad

- No hay cuenta, servidor propio ni telemetría.
- Consulta tu servidor DNS, crt.sh, GitHub, IANA y los registros de dominios. Para revisar una web hace
  una visita normal, que deja tu dirección IP en ese sitio. Se evita con `--no-web`.
- Trata esas webs como hostiles: no ejecuta su código, no envía datos y no se conecta a
  direcciones internas.

Úsalo para proteger marcas propias o que te hayan autorizado a proteger.

## Otras herramientas

[dnstwist](https://github.com/elceef/dnstwist) genera más variantes y compara webs por su
aspecto. [openSquat](https://github.com/atenreiro/opensquat) revisa las listas diarias de
dominios nuevos. PhishVigia se centra en la vigilancia continua y en informes que se entienden sin
ser técnico. Su código es propio y no copia el de ninguna de las dos.

## Datos

La lista de dominios nuevos es de [hagezi/nrd](https://github.com/hagezi/nrd) (GPL-3.0), con datos
de Stamus Labs. Se descarga al usarla y no forma parte de este repositorio. Los certificados
vienen de [crt.sh](https://crt.sh), de Sectigo.

## Sugerencias

Lee [CONTRIBUTING.md](CONTRIBUTING.md). Las vulnerabilidades se comunican como indica
[SECURITY.md](SECURITY.md).

## Licencia

© 2026 CodeGurex. **Todos los derechos reservados.** Puedes descargarlo y usarlo gratis, sin
modificarlo. No puedes modificarlo, copiarlo ni redistribuirlo sin permiso por escrito. Lee la
[licencia completa](LICENSE).
