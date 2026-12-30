// Portafoglio local: atende só este computador (127.0.0.1) e guarda o cofre em um arquivo.
// Os itens já chegam cifrados do navegador; este servidor nunca vê a senha.
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const RAIZ = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const PASTA = process.env.PORTAFOGLIO_DADOS || path.join(os.homedir(), 'Portafoglio-dados');
const ARQUIVO = path.join(PASTA, 'cofre.json');
const PORTA = +process.env.PORTAFOGLIO_PORTA || 8377;
const HOSTS = [`127.0.0.1:${PORTA}`, `localhost:${PORTA}`];
const URL_APP = `http://127.0.0.1:${PORTA}/`;

// só estes arquivos são servidos; os do Firebase são trocados pelas versões locais
const ARQUIVOS = {
  '/': 'index.html', '/index.html': 'index.html', '/app.js': 'app.js', '/estilo.css': 'estilo.css', '/firebase-config.js': 'firebase-config.js',
  '/manifest.webmanifest': 'manifest.webmanifest', '/icone-192.png': 'icone-192.png', '/icone-512.png': 'icone-512.png',
  '/vendor/pdf.min.js': 'vendor/pdf.min.js', '/vendor/pdf.worker.min.js': 'vendor/pdf.worker.min.js', '/vendor/qrcode.js': 'vendor/qrcode.js',
  '/vendor/firebase-app.js': 'local/app.js', '/vendor/firebase-auth.js': 'local/auth.js', '/vendor/firebase-database.js': 'local/database.js',
};
const TIPOS = {'.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.png': 'image/png', '.webmanifest': 'application/manifest+json', '.json': 'application/json'};

fs.mkdirSync(path.join(PASTA, 'copias'), {recursive: true});
// arquivo ilegível derruba o servidor de propósito: melhor parar do que gravar por cima
let dados = fs.existsSync(ARQUIVO) ? JSON.parse(fs.readFileSync(ARQUIVO, 'utf8')) : {};

const partes = p => {
  const k = String(p).split('/').filter(Boolean);
  if (k.some(x => x === '__proto__' || x === 'constructor' || x === 'prototype')) throw new Error('caminho inválido');
  return k;
};
const ler = p => partes(p).reduce((o, k) => (o && Object.hasOwn(o, k) ? o[k] : null), dados);
function escrever(p, v) {
  const k = partes(p), trilha = []; let o = dados;
  if (!k.length) throw new Error('caminho vazio');
  for (const x of k.slice(0, -1)) { trilha.push([o, x]); o = o[x] = Object.hasOwn(o, x) ? o[x] : {}; }
  if (v === null) delete o[k.at(-1)]; else o[k.at(-1)] = v;
  for (const [pai, x] of trilha.reverse()) if (!Object.keys(pai[x]).length) delete pai[x];
}
function gravar() {
  // cópia do estado anterior, uma por dia (guarda as 60 últimas)
  const copia = path.join(PASTA, 'copias', `cofre-${new Date().toISOString().slice(0, 10)}.json`);
  if (fs.existsSync(ARQUIVO) && !fs.existsSync(copia)) {
    fs.copyFileSync(ARQUIVO, copia);
    for (const f of fs.readdirSync(path.dirname(copia)).sort().slice(0, -60)) fs.unlinkSync(path.join(path.dirname(copia), f));
  }
  fs.writeFileSync(ARQUIVO + '.tmp', JSON.stringify(dados));
  fs.renameSync(ARQUIVO + '.tmp', ARQUIVO);
}
function abrirNavegador() {
  if (process.env.PORTAFOGLIO_SEM_NAVEGADOR) return;
  const [cmd, args] = process.platform === 'win32' ? ['cmd', ['/c', 'start', '', URL_APP]] : [process.platform === 'darwin' ? 'open' : 'xdg-open', [URL_APP]];
  spawn(cmd, args, {stdio: 'ignore', detached: true}).on('error', () => {}).unref();
}

const servidor = http.createServer((req, res) => {
  const responder = (status, tipo, corpo) => { res.writeHead(status, {'content-type': tipo, 'cache-control': 'no-store', 'x-content-type-options': 'nosniff', 'x-frame-options': 'DENY'}); res.end(corpo); };
  // barra outros sites abertos no navegador (inclusive por troca de DNS)
  if (!HOSTS.includes(req.headers.host)) return responder(403, 'text/plain', 'host não permitido');
  if (req.headers.origin && !HOSTS.some(h => req.headers.origin === 'http://' + h)) return responder(403, 'text/plain', 'origem não permitida');
  const url = new URL(req.url, URL_APP);
  if (url.pathname === '/api') {
    if (req.method !== 'POST' || req.headers['content-type'] !== 'application/json') return responder(405, 'text/plain', 'não permitido');
    const pedacos = []; let tam = 0;
    req.on('data', d => { tam += d.length; if (tam > 50e6) req.destroy(); else pedacos.push(d); });
    req.on('end', () => {
      try {
        const {op, caminho, valor} = JSON.parse(Buffer.concat(pedacos).toString('utf8'));
        if (op === 'get') return responder(200, TIPOS['.json'], JSON.stringify({valor: ler(caminho)}));
        const antes = JSON.stringify(dados);
        try {
          if (op === 'set') escrever(caminho, valor);
          else if (op === 'update') for (const [k, v] of Object.entries(valor)) escrever(caminho + '/' + k, v);
          else throw new Error('operação desconhecida');
          gravar();
        } catch (e) { dados = JSON.parse(antes); throw e; }
        responder(200, TIPOS['.json'], '{}');
      } catch (e) { console.error(e.message); responder(400, 'text/plain', 'falha ao gravar'); }
    });
    return;
  }
  const arq = Object.hasOwn(ARQUIVOS, url.pathname) && ARQUIVOS[url.pathname];
  if (req.method !== 'GET' || !arq) return responder(404, 'text/plain', 'não encontrado');
  fs.readFile(path.join(RAIZ, arq), (e, b) => e ? responder(404, 'text/plain', 'não encontrado') : responder(200, TIPOS[path.extname(arq)], b));
});
servidor.on('error', e => {
  if (e.code !== 'EADDRINUSE') throw e;
  console.log('O Portafoglio já está aberto.'); abrirNavegador();
});
servidor.listen(PORTA, '127.0.0.1', () => {
  console.log(`Portafoglio aberto em ${URL_APP}\nDados cifrados em ${ARQUIVO}\nFeche esta janela para encerrar.`);
  abrirNavegador();
});
