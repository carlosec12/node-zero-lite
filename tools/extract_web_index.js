// Extrae TB_CAPTIVE_HTML y TB_INDEX_HTML de src/web_index.h a HTML editable.
const fs = require('fs');
const path = require('path');
const srcPath = process.argv[2] || 'C:/Users/Home/Desktop/ESP32 S3/techbridge-repeater/src/web_index.h';
const outDir = process.argv[3] || 'C:/Users/Home/Desktop/ESP32 S3/techbridge-repeater/tools/web';
const src = fs.readFileSync(srcPath, 'utf8');

function unesc(lit) {
  let out = '';
  for (let i = 1; i < lit.length - 1; i++) {
    const c = lit[i];
    if (c === '\\') {
      const n = lit[++i];
      if (n === 'n') out += '\n';
      else if (n === 't') out += '\t';
      else if (n === 'r') out += '\r';
      else if (n === '"') out += '"';
      else if (n === '\\') out += '\\';
      else out += n;
    } else out += c;
  }
  return out;
}

function extract(name) {
  const re = new RegExp('static const char ' + name + '\\[\\] =([\\s\\S]*?);\\n');
  const m = src.match(re);
  if (!m) throw new Error('no encontrado: ' + name);
  const lines = m[1].split('\n').map(s => s.trim()).filter(s => s.startsWith('"') && s.endsWith('"'));
  return lines.map(unesc).join('');
}

fs.mkdirSync(outDir, { recursive: true });
const portal = extract('TB_CAPTIVE_HTML');
const panel = extract('TB_INDEX_HTML');
fs.writeFileSync(path.join(outDir, 'portal.html'), portal, 'utf8');
fs.writeFileSync(path.join(outDir, 'panel.html'), panel, 'utf8');
console.log('portal.html', portal.length, 'bytes | panel.html', panel.length, 'bytes');
