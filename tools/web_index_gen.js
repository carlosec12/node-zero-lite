// Genera src/web_index.h a partir de tools/web/portal.html y tools/web/panel.html.
// Uso: node tools/web_index_gen.js [salida]
const fs = require('fs');
const path = require('path');
const root = path.resolve(__dirname, '..');
const outPath = process.argv[2] || path.join(root, 'src', 'web_index.h');

function escLine(s) {
  let out = '';
  for (const ch of s) {
    if (ch === '\\') out += '\\\\';
    else if (ch === '"') out += '\\"';
    else if (ch === '\t') out += '\\t';
    else if (ch === '\r') out += '\\r';
    else out += ch;
  }
  return out;
}

function toC(html) {
  const lines = html.split('\n');
  return lines.map((l, i) => '"' + escLine(l) + (i < lines.length - 1 ? '\\n' : '') + '"').join('\n');
}

const portal = fs.readFileSync(path.join(root, 'tools', 'web', 'portal.html'), 'utf8');
const panel = fs.readFileSync(path.join(root, 'tools', 'web', 'panel.html'), 'utf8');

const out =
  '#pragma once\n\n' +
  '// Generado por tools/web_index_gen.js desde tools/web/*.html\n' +
  '// Edita los HTML y regenera: node tools/web_index_gen.js\n\n' +
  '// Página pública del Portal Cautivo: marca, logo, botones de contacto, formulario de contacto opcional\n' +
  'static const char TB_CAPTIVE_HTML[] =\n' + toC(portal) + ';\n\n' +
  '// Panel de administración (/admin): 6 pestañas, asistente y modo Simple/Técnico\n' +
  'static const char TB_INDEX_HTML[] =\n' + toC(panel) + ';\n';

fs.writeFileSync(outPath, out, 'utf8');
console.log('escrito', outPath, out.length, 'bytes');
