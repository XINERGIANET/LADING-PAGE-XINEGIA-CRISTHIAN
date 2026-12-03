#!/usr/bin/env node
// Chequeo de calidad estático para la landing (sin dependencias).
//
// Uso:
//   node scripts/quality-check.mjs            -> errores bloquean, advertencias solo se muestran
//   node scripts/quality-check.mjs --strict   -> las advertencias también bloquean
//
// Para permitir una línea concreta que el chequeo marcaría, añade en ella el comentario:
//   quality-check: allow
import { execSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, readFileSync, statSync, readdirSync, writeFileSync, mkdirSync } from 'node:fs';
import path from 'node:path';

const ROOT = process.cwd();
const STRICT = process.argv.includes('--strict');
const UPDATE_INTEGRITY = process.argv.includes('--update-integrity');
const IN_CI = !!process.env.GITHUB_ACTIONS;
const SELF = 'scripts/quality-check.mjs';

// Código de terceros o generado: solo se revisa por secretos y tamaño.
const THIRD_PARTY = [/^vendor\//, /^support\.js$/];
const TEXT_EXT = new Set(['.html', '.htm', '.js', '.mjs', '.cjs', '.css', '.json', '.md', '.yml', '.yaml', '.txt', '.svg', '.sh', '']);
const MAX_FILE_BYTES = 1024 * 1024; // 1 MB: error
const WARN_FILE_BYTES = 500 * 1024; // 500 KB: advertencia

const FORBIDDEN_FILES = [
  [/(^|\/)\.env(\..*)?$/, 'archivo .env con variables de entorno'],
  [/\.(pem|key|p12|pfx)$/i, 'clave o certificado privado'],
  [/(^|\/)id_(rsa|ed25519|ecdsa)(\.pub)?$/, 'clave SSH'],
  [/(^|\/)node_modules\//, 'node_modules no debe subirse'],
  [/(^|\/)(\.DS_Store|Thumbs\.db|desktop\.ini)$/i, 'archivo basura del sistema operativo'],
  [/\.(log|tmp|bak|swp)$/i, 'archivo temporal o de log'],
];

const LOCAL_PATH_RULES = [
  [/\b[A-Za-z]:\\(?:[^\s"'<>|\\]+\\)*[^\s"'<>|]*/g, 'ruta local de Windows'],
  [/\b[A-Za-z]:\/(?:Users|Documents and Settings|Program Files|Windows|laragon|xampp|wamp\d*|inetpub)\b[^\s"'<>]*/gi, 'ruta local de Windows'],
  [/file:\/\/(?:\/|[A-Za-z]:)[^\s"'<>)]*/gi,'enlace file:// (solo funciona en tu computadora)'],
  [/(?<![\w.])\/(?:Users|home)\/[A-Za-z0-9._-]+\/[^\s"'<>)]*/g, 'ruta local de macOS/Linux'],
  [/\bhttps?:\/\/(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\])(?::\d+)?[^\s"'<>)]*/gi, 'URL de servidor local'],
  [/\bhttps?:\/\/(?:192\.168|10\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}(?::\d+)?[^\s"'<>)]*/g, 'URL de red privada'],
];

const SECRET_RULES = [
  [/-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----/g, 'clave privada'],
  [/\bAKIA[0-9A-Z]{16}\b/g, 'clave de acceso de AWS'],
  [/\bgh[pousr]_[A-Za-z0-9]{36,}\b/g, 'token de GitHub'],
  [/\bgithub_pat_[A-Za-z0-9_]{40,}\b/g, 'token de GitHub'],
  [/\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}\b/g, 'clave de API (OpenAI/Anthropic)'],
  [/\bAIza[0-9A-Za-z_-]{35}\b/g, 'clave de API de Google'],
  [/\bxox[abprs]-[A-Za-z0-9-]{10,}\b/g, 'token de Slack'],
  [/\b(?:sk|rk)_live_[A-Za-z0-9]{20,}\b/g, 'clave de Stripe'],
  [/\b(?:password|passwd|pwd|secret|api[_-]?key|token)\s*[:=]\s*["'][^"'\s]{6,}["']/gi, 'credencial escrita en el código'],
];

// --- Seguridad / malware ---------------------------------------------------
const INTEGRITY_FILE = 'security/integrity.json';
// Dominios externos desde los que la página puede cargar recursos.
const ALLOWED_EXTERNAL_HOSTS = ['fonts.googleapis.com', 'fonts.gstatic.com'];
const EXECUTABLE_EXT = /\.(exe|dll|so|dylib|bin|bat|cmd|com|ps1|psm1|vbs|vbe|wsf|wsh|hta|scr|pif|msi|msp|jar|apk|app|dmg|lnk|reg|cpl|gadget|iso|img)$/i;
const MAGIC = {
  '.png': (b) => b.length >= 8 && b.readUInt32BE(0) === 0x89504e47,
  '.webp': (b) => b.length >= 12 && b.toString('ascii', 0, 4) === 'RIFF' && b.toString('ascii', 8, 12) === 'WEBP',
  '.jpg': (b) => b.length >= 3 && b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff,
  '.jpeg': (b) => b.length >= 3 && b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff,
  '.gif': (b) => b.length >= 4 && b.toString('ascii', 0, 4) === 'GIF8',
  '.ico': (b) => b.length >= 4 && b.readUInt32BE(0) === 0x00000100,
  '.avif': (b) => b.length >= 12 && b.toString('ascii', 4, 12).startsWith('ftypavi'),
  '.woff2': (b) => b.length >= 4 && b.toString('ascii', 0, 4) === 'wOF2',
  '.woff': (b) => b.length >= 4 && b.toString('ascii', 0, 4) === 'wOFF',
};
const MALWARE_RULES = [
  [/\beval\s*\(/g, 'uso de eval() (ejecuta texto como código)'],
  [/\bnew\s+Function\s*\(/g, 'uso de new Function() (ejecuta texto como código)'],
  [/\bdocument\.write(?:ln)?\s*\(/g, 'uso de document.write() (patrón típico de inyección)'],
  [/\b(?:setTimeout|setInterval)\s*\(\s*["'`]/g, 'setTimeout/setInterval con texto como código'],
  [/\bunescape\s*\(/g, 'uso de unescape() (patrón típico de código ofuscado)'],
  [/\batob\s*\([^)]*\)[\s\S]{0,40}\b(?:eval|Function|write)\b/g, 'decodifica base64 y lo ejecuta'],
  [/(?:String\.fromCharCode\s*\([^)]*\)\s*\+?\s*){3,}/g, 'cadena armada con fromCharCode (código ofuscado)'],
  [/(?:\\x[0-9a-fA-F]{2}){20,}|(?:\\u[0-9a-fA-F]{4}){20,}/g, 'texto largo en escapes hexadecimales (código ofuscado)'],
  [/\b(?:coinhive|coin-hive|cryptonight|cryptoloot|crypto-loot|jsecoin|webminer|deepminer|xmrig|minero\.cc|coinimp|webmine)\b/gi, 'firma de minero de criptomonedas'],
  [/<meta[^>]+http-equiv\s*=\s*["']?refresh/gi, 'redirección automática con <meta refresh>'],
  [/\b(?:window\.|document\.|top\.)?location(?:\.href)?\s*=\s*["'`]https?:\/\//g, 'redirección a un sitio externo'],
  [/\blocation\.(?:replace|assign)\s*\(\s*["'`]https?:\/\//g, 'redirección a un sitio externo'],
  [/href\s*=\s*["']\s*javascript:/gi, 'enlace javascript: (patrón típico de inyección)'],
  [/<iframe\b/gi, '<iframe> (incrusta otra página; revisa que sea legítimo)'],
  [/<(?:object|embed|applet)\b/gi, '<object>/<embed>/<applet> (contenido ejecutable incrustado)'],
  [/<form\b[^>]*\baction\s*=\s*["']https?:\/\//gi, 'formulario que envía datos a un sitio externo'],
  [/[‪-‮⁦-⁩]/g, 'carácter Unicode invisible de control bidireccional (ataque "Trojan Source")'],
];
const SVG_RULES = [
  [/<script\b/gi, 'SVG con <script>'],
  [/\son[a-z]+\s*=/gi, 'SVG con manejador de eventos (onload, onclick...)'],
  [/javascript:/gi, 'SVG con enlace javascript:'],
  [/<foreignObject\b/gi, 'SVG con <foreignObject> (puede incrustar HTML)'],
];

const results = [];
const report = (level, file, line, rule, msg) => results.push({ level, file, line, rule, msg });

function listFiles() {
  try {
    const out = execSync('git ls-files -z --cached --others --exclude-standard', { cwd: ROOT, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] });
    return out.split('\0').filter(Boolean).filter((f) => existsSync(path.join(ROOT, f)));
  } catch {
    const walk = (dir) => readdirSync(dir, { withFileTypes: true }).flatMap((d) => {
      if (d.name === '.git' || d.name === 'node_modules') return [];
      const p = path.join(dir, d.name);
      return d.isDirectory() ? walk(p) : [path.relative(ROOT, p).split(path.sep).join('/')];
    });
    return walk(ROOT);
  }
}

function lineOf(text, index) {
  let n = 1;
  for (let i = text.indexOf('\n'); i !== -1 && i < index; i = text.indexOf('\n', i + 1)) n++;
  return n;
}
function lineText(text, index) {
  const s = text.lastIndexOf('\n', index - 1) + 1;
  const e = text.indexOf('\n', index);
  return text.slice(s, e === -1 ? text.length : e);
}
const allowed = (text, index) => lineText(text, index).includes('quality-check: allow');
// Quita data URIs (base64) para que no den falsos positivos.
const stripDataUris = (t) => t.replace(/data:[a-z]+\/[a-z0-9.+-]+(?:;[a-z0-9=.-]+)*,[^"')\s]*/gi, (m) => ' '.repeat(m.length));
const short = (s) => (s.length > 90 ? s.slice(0, 87) + '...' : s);

function scan(file, text, rules, level, ruleName) {
  for (const [re, desc] of rules) {
    re.lastIndex = 0;
    for (let m; (m = re.exec(text)); ) {
      if (allowed(text, m.index)) continue;
      report(level, file, lineOf(text, m.index), ruleName, `${desc}: ${short(m[0])}`);
    }
  }
}

function checkHtml(file, raw, text) {
  const head = raw.slice(0, 4000);
  if (!/^\s*<!doctype html>/i.test(raw)) report('error', file, 1, 'html-base', 'falta <!DOCTYPE html> al inicio');
  if (!/<html[^>]*\slang="[a-z-]+"/i.test(head)) report('error', file, 1, 'html-base', 'falta el atributo lang en <html>');
  if (!/<meta[^>]+charset=/i.test(head)) report('error', file, 1, 'html-base', 'falta <meta charset>');
  if (!/<meta[^>]+name="viewport"/i.test(head)) report('error', file, 1, 'html-base', 'falta <meta name="viewport"> (la página no sería responsive)');
  if (!/<title>[^<]+<\/title>/i.test(raw)) report('error', file, 1, 'html-base', 'falta <title> o está vacío');
  if (!/<meta[^>]+name="description"/i.test(head)) report('warning', file, 1, 'seo', 'falta <meta name="description"> (SEO)');

  // Referencias a archivos locales que no existen.
  const refRe = /\b(?:src|href|poster|data-src)\s*=\s*"([^"]+)"|url\(\s*['"]?([^'")]+)['"]?\s*\)/gi;
  for (let m; (m = refRe.exec(raw)); ) {
    const ref = (m[1] || m[2] || '').trim();
    if (!ref || /^(?:#|https?:|\/\/|mailto:|tel:|data:|javascript:|blob:)/i.test(ref) || ref.includes('{{')) continue;
    const clean = decodeURI(ref.split(/[?#]/)[0]);
    const target = clean.startsWith('/') ? path.join(ROOT, clean) : path.join(ROOT, path.dirname(file), clean);
    if (!existsSync(target)) report('error', file, lineOf(raw, m.index), 'missing-file', `el archivo referenciado no existe: ${ref}`);
  }

  // Recursos cargados desde dominios externos no autorizados.
  const extRe = /<(script|link|img|iframe|source|video|audio|embed)\b[^>]*?\b(?:src|href)\s*=\s*["']((?:https?:)?\/\/([^/"'?#:]+)[^"']*)["'][^>]*>/gi;
  for (let m; (m = extRe.exec(text)); ) {
    const [tag, url, host] = [m[1].toLowerCase(), m[2], m[3].toLowerCase()];
    if (ALLOWED_EXTERNAL_HOSTS.includes(host) || allowed(text, m.index)) continue;
    const executes = tag === 'script' || tag === 'iframe' || tag === 'embed' || (tag === 'link' && /rel\s*=\s*["'][^"']*(stylesheet|preload|modulepreload|import)/i.test(m[0]));
    report(executes ? 'error' : 'warning', file, lineOf(text, m.index), 'external-resource',
      `<${tag}> carga desde un dominio no autorizado (${host}): ${short(url)}. Si es legítimo, añádelo a ALLOWED_EXTERNAL_HOSTS`);
  }
  // Bloques <script> con texto codificado muy largo (posible payload oculto).
  for (let m, re = /<script\b[^>]*>([\s\S]*?)<\/script>/gi; (m = re.exec(text)); ) {
    const blob = /[A-Za-z0-9+/=]{2000,}/.exec(m[1]);
    if (blob) report('error', file, lineOf(text, m.index + m[0].indexOf(blob[0])), 'malware', 'bloque <script> con un texto codificado de más de 2000 caracteres (posible código oculto)');
  }

  // Imágenes sin texto alternativo.
  for (let m, re = /<img\b(?![^>]*\balt=)[^>]*>/gi; (m = re.exec(text)); ) {
    report('warning', file, lineOf(text, m.index), 'a11y', `imagen sin atributo alt: ${short(m[0])}`);
  }
  // target=_blank sin rel=noopener.
  for (let m, re = /<a\b[^>]*target="_blank"[^>]*>/gi; (m = re.exec(text)); ) {
    if (!/rel="[^"]*noopener/i.test(m[0])) report('warning', file, lineOf(text, m.index), 'security', 'enlace con target="_blank" sin rel="noopener"');
  }
  // Enlaces vacíos.
  const empty = [...text.matchAll(/href="#"/g)];
  if (empty.length) report('warning', file, lineOf(text, empty[0].index), 'empty-link', `${empty.length} enlace(s) con href="#" sin destino`);
  // Textos de relleno pendientes ([WHATSAPP], [000], [Nombre]...).
  const ph = new Map();
  for (let m, re = /(?<![\w\])])\[[A-ZÁÉÍÓÚÑ0-9][^\]\[\n"'=<>{}();]{0,60}\]/g; (m = re.exec(text)); ) {
    if (allowed(text, m.index)) continue;
    if (!ph.has(m[0])) ph.set(m[0], lineOf(text, m.index));
  }
  for (let m, re = /wa\.me\/(\d*0{6,}\d*)/g; (m = re.exec(text)); ) if (!ph.has(m[0])) ph.set(m[0], lineOf(text, m.index));
  for (const [p, line] of ph) report('warning', file, line, 'placeholder', `texto de relleno pendiente: ${p}`);
}

function checkOwnCode(file, text) {
  for (let m, re = /\bdebugger\s*;?/g; (m = re.exec(text)); ) {
    if (!allowed(text, m.index)) report('error', file, lineOf(text, m.index), 'debug', 'sentencia debugger olvidada');
  }
  // Las herramientas de scripts/ escriben en la terminal a propósito.
  if (file.startsWith('scripts/')) return;
  for (let m, re = /\bconsole\.log\s*\(/g; (m = re.exec(text)); ) {
    if (!allowed(text, m.index)) report('warning', file, lineOf(text, m.index), 'debug', 'console.log olvidado');
  }
}

// ---------------------------------------------------------------------------
const files = listFiles();
const referencedText = [];

const hashOf = (buf) => createHash('sha256').update(buf.toString('utf8').replace(/\r\n/g, '\n')).digest('hex');
const thirdPartyHashes = {};

for (const file of files) {
  if (file === SELF) continue;
  const abs = path.join(ROOT, file);
  const size = statSync(abs).size;
  const forbidden = FORBIDDEN_FILES.find(([re]) => re.test(file));
  if (forbidden) report('error', file, 1, 'forbidden-file', forbidden[1]);
  if (size > MAX_FILE_BYTES) report('error', file, 1, 'file-size', `pesa ${(size / 1048576).toFixed(1)} MB (máximo 1 MB); optimízalo`);
  else if (size > WARN_FILE_BYTES) report('warning', file, 1, 'file-size', `pesa ${Math.round(size / 1024)} KB; conviene optimizarlo`);

  const ext = path.extname(file).toLowerCase();
  const buf = readFileSync(abs);

  // Ejecutables (por extensión o por contenido, aunque se disfracen de imagen).
  if (EXECUTABLE_EXT.test(file)) report('error', file, 1, 'malware', 'archivo ejecutable o script de sistema; no debe estar en una landing');
  else if (buf.length >= 4 && (buf.toString('ascii', 0, 2) === 'MZ' || buf.readUInt32BE(0) === 0x7f454c46 || buf.readUInt32BE(0) === 0xcafebabe || buf.readUInt32BE(0) === 0xfeedface || buf.readUInt32BE(0) === 0xcffaedfe)) {
    report('error', file, 1, 'malware', 'el contenido es un programa ejecutable (Windows/Linux/macOS) aunque la extensión diga otra cosa');
  } else if (buf.length >= 4 && buf.readUInt32BE(0) === 0x504b0304 && !/\.(zip|docx|xlsx|pptx)$/i.test(file)) {
    report('error', file, 1, 'malware', 'el contenido es un archivo comprimido (ZIP/JAR) disfrazado con otra extensión');
  }
  // Imágenes y fuentes: el contenido tiene que coincidir con la extensión.
  if (MAGIC[ext] && !MAGIC[ext](buf)) report('error', file, 1, 'malware', `la extensión dice ${ext} pero el contenido no es de ese tipo (posible archivo disfrazado)`);

  if (!TEXT_EXT.has(ext)) continue;
  const raw = buf.toString('utf8');
  const text = stripDataUris(raw);
  const thirdParty = THIRD_PARTY.some((re) => re.test(file));

  scan(file, text, SECRET_RULES, 'error', 'secret');
  if (ext === '.svg') scan(file, raw, SVG_RULES, 'error', 'malware');
  if (thirdParty) {
    if (/\.m?js$/.test(ext)) thirdPartyHashes[file] = hashOf(buf);
    referencedText.push(text);
    continue;
  }

  scan(file, text, LOCAL_PATH_RULES, 'error', 'local-path');
  if (/\.(html?|m?js|cjs|svg)$/.test(ext)) scan(file, text, MALWARE_RULES, 'error', 'malware');
  for (let m, re = /^(?:<{7}|>{7})(?: .*)?$|^={7}$/gm; (m = re.exec(text)); ) {
    report('error', file, lineOf(text, m.index), 'merge-conflict', 'marcador de conflicto de merge sin resolver');
  }
  if (/\.(html?|m?js|cjs)$/.test(ext)) checkOwnCode(file, text);
  if (/\.html?$/.test(ext)) { checkHtml(file, raw, text); referencedText.push(text); }
}

if (!files.includes('index.html')) report('error', 'index.html', 1, 'html-base', 'falta index.html en la raíz (el servidor no mostraría nada)');

// Integridad del código de terceros (vendor/, support.js): cualquier cambio en
// estos archivos, por mínimo que sea, hace fallar el chequeo hasta que alguien
// lo revise y actualice las huellas con --update-integrity.
if (UPDATE_INTEGRITY) {
  mkdirSync(path.join(ROOT, path.dirname(INTEGRITY_FILE)), { recursive: true });
  const sorted = Object.fromEntries(Object.entries(thirdPartyHashes).sort());
  writeFileSync(path.join(ROOT, INTEGRITY_FILE), JSON.stringify({ algorithm: 'sha256 (saltos de línea normalizados a LF)', files: sorted }, null, 2) + '\n');
  console.log(`Huellas actualizadas en ${INTEGRITY_FILE} (${Object.keys(sorted).length} archivos). Revisa el diff antes de hacer commit.`);
} else if (!existsSync(path.join(ROOT, INTEGRITY_FILE))) {
  report('error', INTEGRITY_FILE, 1, 'integrity', 'no existe el registro de huellas; créalo con: node scripts/quality-check.mjs --update-integrity');
} else {
  const known = JSON.parse(readFileSync(path.join(ROOT, INTEGRITY_FILE), 'utf8')).files || {};
  for (const [file, hash] of Object.entries(thirdPartyHashes)) {
    if (!known[file]) report('error', file, 1, 'integrity', 'archivo de terceros nuevo y no registrado; revísalo y ejecuta --update-integrity si es legítimo');
    else if (known[file] !== hash) report('error', file, 1, 'integrity', 'el archivo fue modificado respecto a la versión aprobada (posible código inyectado)');
  }
  for (const file of Object.keys(known)) {
    if (!thirdPartyHashes[file]) report('error', file, 1, 'integrity', 'archivo registrado que ya no existe; si se quitó a propósito, ejecuta --update-integrity');
  }
}

// Archivos de assets/ que nadie usa.
const allRefs = referencedText.join('\n');
for (const file of files.filter((f) => f.startsWith('assets/'))) {
  const base = path.basename(file, path.extname(file));
  if (!allRefs.includes(base)) report('warning', file, 1, 'unused-asset', 'archivo en assets/ que la página no usa');
}

// ---------------------------------------------------------------------------
const errors = results.filter((r) => r.level === 'error');
const warnings = results.filter((r) => r.level === 'warning');
const esc = (s) => String(s).replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A');

for (const r of [...errors, ...warnings]) {
  if (IN_CI) console.log(`::${r.level} file=${r.file},line=${r.line},title=${r.rule}::${esc(r.msg)}`);
  else console.log(`${r.level === 'error' ? '✖ ERROR  ' : '⚠ AVISO  '} ${r.file}:${r.line}  [${r.rule}]  ${r.msg}`);
}

console.log(`\nArchivos revisados: ${files.length} · Errores: ${errors.length} · Advertencias: ${warnings.length}${STRICT ? ' (modo estricto)' : ''}`);
const failed = errors.length > 0 || (STRICT && warnings.length > 0);
console.log(failed ? '✖ El chequeo de calidad falló.' : '✔ Chequeo de calidad aprobado.');
process.exit(failed ? 1 : 0);
