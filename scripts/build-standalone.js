/**
 * Génère la version autonome : un seul fichier HTML (code, styles et jeu de démonstration inclus)
 * qui s'ouvre d'un double-clic, sans Node.js. Sortie : docs/index.html (GitHub Pages) et Veille-CVE.html.
 *
 * Assemblage volontairement minimal, adapté au style de ce projet : imports nommés en tête de module,
 * exports « export const / function / class ». Toute autre forme fait échouer la génération.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const read = (p) => fs.readFileSync(path.join(ROOT, p), 'utf8').replace(/^﻿/, '').replace(/\r\n/g, '\n');

const modules = [];
const seen = new Set();

const resolve = (spec, from) => (spec.startsWith('/shared/')
  ? `src${spec}`
  : path.posix.join(path.posix.dirname(from), spec));

function add(file) {
  if (seen.has(file)) return;
  seen.add(file);
  const names = [];
  let code = read(file)
    .replace(/^import\s+(?:\{([^}]*)\}\s+from\s+)?'([^']+)';$/gm, (_, list, spec) => {
      const dep = resolve(spec, file);
      add(dep);
      if (!list) return '';
      const bindings = list.split(',').map((s) => s.trim()).filter(Boolean).map((s) => s.replace(/\s+as\s+/, ': '));
      return `const { ${bindings.join(', ')} } = __m[${JSON.stringify(dep)}];`;
    })
    .replace(/^export\s+((?:async\s+)?function\*?|const|class)\s+([\w$]+)/gm, (_, kind, name) => { names.push(name); return `${kind} ${name}`; });
  const left = code.match(/^(?:import|export)\b.*$/m);
  if (left) throw new Error(`${file} : syntaxe non prise en charge par l'assembleur : ${left[0]}`);
  modules.push(`// ---- ${file}\n__m[${JSON.stringify(file)}] = (() => {\n${code}\nreturn { ${names.join(', ')} };\n})();`);
}
add('public/js/standalone.js');

const dataset = JSON.stringify(JSON.parse(read('data/sample-dataset.json')));
// « </script » et « <!-- » dans le code ou les données ne doivent pas fermer la balise
const news = JSON.stringify(JSON.parse(read('data/actualite.json'))); // relevé de secours, remplacé en ligne par celui du jour
const soc = JSON.stringify(JSON.parse(read('data/flux-soc.json')));
const script = `'use strict';\nglobalThis.VEILLE_DATASET = ${dataset};\nglobalThis.VEILLE_NEWS = ${news};\nglobalThis.VEILLE_SOC = ${soc};\nconst __m = {};\n${modules.join('\n')}\n`
  .replace(/<\/(script)/gi, '<\\/$1').replace(/<!--/g, '<\\!--');

new vm.Script(script, { filename: 'Veille-CVE.html' }); // échoue ici si l'assemblage n'est pas du JavaScript valide
const hash = crypto.createHash('sha256').update(script).digest('base64');
const csp = `default-src 'none'; script-src 'sha256-${hash}'; style-src 'unsafe-inline'; img-src data:; connect-src https: http:; base-uri 'none'; form-action 'none'`;

const swap = (html, a, b) => {
  if (!html.includes(a)) throw new Error(`index.html : repère absent ${a}`);
  return html.replace(a, () => b);
};
let html = read('public/index.html');
html = swap(html, '  <meta name="viewport"', `  <meta http-equiv="Content-Security-Policy" content="${csp}">\n  <meta name="referrer" content="no-referrer">\n  <meta name="viewport"`);
html = swap(html, '  <link rel="stylesheet" href="/css/app.css">', `  <style>\n${read('public/css/app.css')}</style>`);
html = swap(html, '  <script type="module" src="/js/app.js"></script>\n', '');
html = swap(html, 'href="/api/cves/export.csv"', 'href="#"');
html = swap(html, '</body>', `<script>${script}</script>\n</body>`);

fs.mkdirSync(path.join(ROOT, 'docs'), { recursive: true });
fs.writeFileSync(path.join(ROOT, 'docs', '.nojekyll'), '');
for (const out of ['docs/index.html', 'Veille-CVE.html']) fs.writeFileSync(path.join(ROOT, out), html);
console.log(`Veille-CVE.html : ${Math.round(html.length / 1024)} Ko, ${modules.length} modules`);
