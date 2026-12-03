# Landing — Escritorio — design reference

This is a design mockup created in a visual design tool, exported as a
standalone page. Treat it as a REFERENCE MOCKUP, not production code:
the markup and inline styles carry the design's precise values — colors,
font sizes, spacing, radii, shadows, layout — which an implementation
should replicate faithfully in its own components and styling system
rather than copy wholesale.

## Contents

- `index.html` — the artboard (a Design Component: an `<x-dc>`
  template + a small logic class). The values to replicate live in its
  inline `style="…"` attributes and the `<helmet><style>` block.
- `assets/` — files uploaded to the design (images, fonts, media)
- `support.js`, `vendor/react*.js` — the runtime that renders the
  component in a browser; not part of the design.

## Uploaded files

Images, fonts and media uploaded to the design are written once each under
`assets/` — 14 in this export — and the exported files refer to them there. A
reference a script puts together while the page runs (for example
`"/_blob/" + id`) is not rewritten and does not load from this folder.

## Viewing

Serve the folder (e.g. `python3 -m http.server`) and open `index.html`;
some browsers block the scripts over file://.

---

# Calidad, seguridad y CI

Cada commit, cada push y cada pull request pasan por chequeos automáticos.
Un PR solo debería fusionarse con el CI en verde.

## Primera vez (en cada computadora)

```sh
npm install        # instala la herramienta de pruebas y activa los hooks de git
```

`npm install` configura `git config core.hooksPath .githooks`. Requiere Node.js 20 o superior.

## Qué se revisa

| Cuándo | Qué corre | Qué bloquea |
|---|---|---|
| `git commit` (hook `pre-commit`) | `npm run check` | Errores de calidad o seguridad |
| `git push` (hook `pre-push`) | `npm run test:smoke` | Errores al abrir la página en Chrome |
| Pull request y push a `main` (GitHub Actions) | Ambos, más `npm audit` | Cualquier error: el PR queda en rojo |

**`npm run check`** (`scripts/quality-check.mjs`, sin dependencias):

- **Rutas locales**: `C:\Users\...`, `file:///`, `/home/...`, `localhost`, `127.0.0.1`, IPs privadas. <!-- quality-check: allow -->

- **Archivos rotos**: `src`/`href` que apuntan a archivos que no existen.
- **Secretos**: tokens de GitHub, claves de AWS, Google, OpenAI/Anthropic, Stripe y Slack, claves privadas, contraseñas en el código, archivos `.env`.
- **Malware**:
  - `eval`, `new Function`, `document.write` y código ofuscado (hex, `fromCharCode`, base64 ejecutado).
  - Mineros de criptomonedas.
  - Redirecciones a sitios externos, `<iframe>`/`<object>`/`<embed>` y formularios que envían datos a otros dominios.
  - Scripts o estilos cargados desde dominios no autorizados.
  - Caracteres Unicode invisibles ("Trojan Source").
  - SVG con scripts.
  - Ejecutables (`.exe`, `.bat`, `.ps1`…) y archivos disfrazados (por ejemplo, un `.png` que en realidad es un programa).
- **Integridad del código de terceros**: `vendor/*.js` y `support.js` están registrados con su huella SHA-256 en `security/integrity.json`. Si cambia un solo carácter, el chequeo falla.
- **HTML base**: `doctype`, `lang`, `charset`, `viewport`, `title`, `index.html` presente.
- **Otros**: conflictos de merge sin resolver, `debugger` olvidado, archivos de más de 1 MB, archivos basura (`.DS_Store`, `.log`…).
- **Advertencias (no bloquean)**: textos de relleno (`[WHATSAPP]`, `[000]`…), enlaces `href="#"`, imágenes sin `alt`, `console.log`, assets sin usar y falta de meta description. Con `npm run check:strict` también bloquean (úsalo antes de publicar).

**`npm run test:smoke`** (`scripts/smoke-test.mjs`): abre `index.html` en Chrome sin interfaz a 390, 768 y 1440 px. Falla si hay errores de JavaScript o de consola, archivos que no cargan, imágenes rotas o contenido que se sale de la pantalla. Las capturas quedan en `smoke-shots/` y, en el CI, como artefacto del workflow.

## Protecciones del propio CI

- Permisos de solo lectura (`contents: read`).
- Acciones fijadas a un commit exacto.
- `npm ci --ignore-scripts`: ninguna dependencia puede ejecutar código al instalarse.
- Aviso en el PR cuando se modifican archivos sensibles (workflows, hooks, chequeos, dependencias o código de terceros).

## Casos especiales

- **Actualizar código de terceros a propósito** (`vendor/`, `support.js`): revisa el cambio y luego ejecuta `npm run integrity:update` y haz commit de `security/integrity.json`.
- **Permitir un dominio externo nuevo** (por ejemplo, un CDN): añádelo a `ALLOWED_EXTERNAL_HOSTS` en `scripts/quality-check.mjs`.
- **Una línea que es correcta pero el chequeo marca**: añade en esa línea el comentario `quality-check: allow`.
- **Saltar un hook en una emergencia**: `git commit --no-verify` / `git push --no-verify`. El CI lo volverá a revisar igualmente.

## Despliegue

En la VPS basta con servir estos archivos: `index.html`, `support.js`, `vendor/` y `assets/`. Las carpetas `scripts/`, `security/`, `.github/` y `.githooks/` y los archivos `package*.json` son solo herramientas de desarrollo.
