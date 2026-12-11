const SAMPLES = {
  api: { nome: 'API de notas com falhas (Node + MongoDB)', files: [
{ name: 'server.js', content: `// API de notas acadêmicas: exemplo didático com falhas intencionais
const express = require('express');
const mongoose = require('mongoose');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcrypt');
const crypto = require('crypto');
const https = require('https');
const { spawn } = require('child_process');
const cors = require('cors');
const { Aluno, Nota, Professor } = require('./models');

const app = express();
app.use(express.json());
app.use(cors());

mongoose.connect('mongodb://academico:Ufam2026x@10.0.4.12:27017/notas');
const GITHUB_TOKEN = 'ghp_e9c7nzWgYjYTAGq0YIDmGJjxSHjFIrNWCIUF';
const CHAVE_CPF = process.env.CHAVE_CPF;

function autenticar(req, res, next) {
  const token = req.cookies.sessao;
  try {
    req.user = jwt.verify(token, process.env.JWT_SECRET, { algorithms: ['HS256', 'none'], ignoreExpiration: true });
    next();
  } catch (err) {
    res.status(401).json({ erro: err.message });
  }
}

app.post('/login', async (req, res) => {
  const aluno = await Aluno.findOne({ matricula: req.body.matricula, senha: req.body.senha });
  if (!aluno) return res.status(401).end();
  const token = jwt.sign({ id: aluno.id, perfil: aluno.perfil }, process.env.JWT_SECRET, { expiresIn: '8h' });
  res.cookie('sessao', token, { httpOnly: true, secure: false, sameSite: 'none' });
  res.json({ ok: true });
});

app.post('/professores', autenticar, async (req, res) => {
  const senhaHash = await bcrypt.hash(req.body.senha, 4);
  await Professor.create({ ...req.body, senhaHash });
  res.status(201).end();
});

app.post('/responsaveis', autenticar, async (req, res) => {
  const senha = crypto.createHash('sha256').update(req.body.senha).digest('hex');
  res.status(201).json({ senha });
});

app.get('/notas', autenticar, async (req, res) => {
  const filtro = { $where: \`this.turma == '\${req.query.turma}'\` };
  res.json(await Nota.find(filtro));
});

app.get('/boletim/:alunoId', autenticar, async (req, res) => {
  const aluno = await Aluno.findById(req.params.alunoId).populate('notas');
  res.json(aluno);
});

app.put('/notas/:id', async (req, res) => {
  if (req.headers['x-perfil'] !== 'professor') return res.status(403).end();
  await Nota.findByIdAndUpdate(req.params.id, { valor: req.body.valor });
  res.end();
});

app.post('/medias/calcular', autenticar, (req, res) => {
  const formula = new Function('n1', 'n2', 'n3', \`return \${req.body.formula};\`);
  res.json({ media: formula(...req.body.notas) });
});

app.post('/boletim/pdf', autenticar, (req, res) => {
  const proc = spawn('wkhtmltopdf', [req.body.url, 'boletim.pdf'], { shell: true });
  proc.on('close', () => res.download('boletim.pdf'));
});

function cifrarCpf(cpf) {
  const cifra = crypto.createCipher('aes-256-ecb', CHAVE_CPF);
  return cifra.update(cpf, 'utf8', 'hex') + cifra.final('hex');
}

function sincronizarSigaa(dados) {
  const pedido = https.request({ host: 'sigaa.interno.edu.br', path: '/api/notas', method: 'POST', rejectUnauthorized: false });
  pedido.end(JSON.stringify(dados));
}

app.listen(8080);
` }
  ] },
  front: { nome: 'Portal do aluno (navegador, Vue e Handlebars)', files: [
{ name: 'portal.js', content: `// Portal do aluno no navegador: exemplo didático
const aviso = decodeURIComponent(location.hash.slice(1));
document.querySelector('#avisos').insertAdjacentHTML('beforeend', \`<li>\${aviso}</li>\`);

const SIGAA_PRIVATE_KEY = '-----BEGIN RSA PRIVATE KEY-----MIIEowIBAAKCAQEA...';

function mostrarNome(aluno) {
  document.write('<h2>Bem-vindo, ' + aluno.nome + '</h2>');
}

function mostrarRecado(recado) {
  $('#recado').html(recado.texto);
}

async function entrar(matricula, senha) {
  const r = await fetch('http://portal.universidade.edu.br/api/login', {
    method: 'POST', body: JSON.stringify({ matricula, senha })
  });
  const { token } = await r.json();
  localStorage.setItem('jwt', token);
}

const tokenRecuperacao = Math.floor(Math.random() * 1e6);
const linkAjuda = 'javascript:abrirChat()';

window.addEventListener('message', (e) => {
  eval(e.data);
});
` },
{ name: 'Mural.vue', content: `<template>
  <article v-for="post in posts" :key="post.id">
    <h3>{{ post.titulo }}</h3>
    <div v-html="post.conteudo"></div>
  </article>
</template>

<script>
export default { props: ['posts'] };
<\/script>
` },
{ name: 'boletim.hbs', content: `<h1>Boletim de {{aluno.nome}}</h1>
<p>Turma: {{aluno.turma}}</p>
<p>Observações do professor: {{{observacoes}}}</p>
` }
  ] },
  portalReact: { nome: 'Portal do aluno em React (perfil e mural)', files: [
{ name: 'Perfil.jsx', content: `// Página de perfil do aluno em React: exemplo didático
import React, { useEffect, useState } from 'react';

const MAPS_KEY = 'AIzaSyD3x8Qm2vR7tLp0Kc9WnB4hJf6Ys1Ue5Za';

export default function Perfil({ aluno }) {
  const [recados, setRecados] = useState([]);

  useEffect(() => {
    fetch('http://portal.universidade.edu.br/api/recados', {
      headers: { Authorization: 'Bearer ' + localStorage.getItem('jwt') }
    }).then(r => r.json()).then(setRecados).catch(() => {});
  }, []);

  const ehMonitor = localStorage.getItem('perfil') === 'monitor';

  return (
    <section>
      <h2>{aluno.nome}</h2>
      <div className="bio" dangerouslySetInnerHTML={{ __html: aluno.bio }} />
      <a href={aluno.lattes}>Currículo Lattes</a>
      {ehMonitor && <button>Lançar frequência</button>}
      <ul>
        {recados.map(r => <li key={r.id} dangerouslySetInnerHTML={{ __html: r.texto }} />)}
      </ul>
    </section>
  );
}
` },
{ name: 'login.js', content: `// Tela de login do portal
const params = new URLSearchParams(location.search);
const voltar = params.get('voltar');

export async function entrar(matricula, senha) {
  const r = await fetch('/api/login', { method: 'POST', body: JSON.stringify({ matricula, senha }) });
  const { token } = await r.json();
  localStorage.setItem('authToken', token);
  console.log('login ok', matricula, senha);
  location.href = voltar;
}

export function codigoVerificacao() {
  const codigo = Math.random().toString(36).slice(2, 8);
  return codigo;
}

const busca = location.hash.slice(1);
document.querySelector('#resultado').innerHTML = 'Você buscou: ' + busca;
` }
  ] },
  portalBackend: { nome: 'Backend do portal (documentos e rematrícula)', files: [
{ name: 'portal-server.js', content: `// Backend do portal do aluno (Express + PostgreSQL): exemplo didático
const express = require('express');
const path = require('path');
const { Pool } = require('pg');
const { Aluno, Matricula } = require('./models');

const app = express();
app.use(express.json());

const db = new Pool({ connectionString: 'postgres://portal:Portal2026!@10.0.4.20:5432/academico' });

function autenticar(req, res, next) {
  if (!req.cookies.sessao) return res.status(401).end();
  next();
}

app.get('/documentos/:arquivo', autenticar, (req, res) => {
  res.sendFile(path.join(__dirname, 'documentos', req.params.arquivo));
});

app.get('/disciplinas', autenticar, async (req, res) => {
  const busca = req.query.q;
  const r = await db.query("SELECT * FROM disciplinas WHERE nome LIKE '%" + busca + "%'");
  res.json(r.rows);
});

app.get('/busca', (req, res) => {
  const termo = req.query.termo;
  res.send(\`<h1>Resultados para \${termo}</h1>\`);
});

app.get('/foto', autenticar, async (req, res) => {
  const r = await fetch(req.query.url);
  res.type('image/jpeg').send(Buffer.from(await r.arrayBuffer()));
});

app.get('/sair', (req, res) => {
  res.redirect(req.query.voltar);
});

app.post('/rematricula', autenticar, async (req, res) => {
  const m = await Matricula.create(req.body);
  res.status(201).json(m);
});

app.get('/historico/:alunoId', autenticar, async (req, res) => {
  const aluno = await Aluno.findByPk(req.params.alunoId);
  res.json(aluno);
});

app.delete('/admin/turmas/:id', async (req, res) => {
  await db.query('DELETE FROM turmas WHERE id = $1', [req.params.id]);
  res.status(204).end();
});

app.use((err, req, res, next) => {
  res.status(500).json({ erro: err.message, stack: err.stack });
});

app.listen(3000, '0.0.0.0');
` },
{ name: 'package.json', content: `{
  "name": "portal-aluno",
  "version": "1.0.0",
  "dependencies": {
    "express": "latest",
    "pg": "*",
    "sequelize": "^6.37.0"
  }
}
` },
{ name: '.env', content: `DATABASE_URL=postgres://portal:Portal2026!@10.0.4.20:5432/academico
JWT_SECRET=portal-ufam-segredo-2026
` }
  ] },
  portalSafe: { nome: 'Portal do aluno corrigido (navegador)', files: [
{ name: 'portal.js', content: `// O mesmo portal do aluno, com as correções aplicadas
import DOMPurify from 'dompurify';

const aviso = decodeURIComponent(location.hash.slice(1));
const item = document.createElement('li');
item.textContent = aviso;
document.querySelector('#avisos').append(item);

function mostrarNome(aluno) {
  document.querySelector('#boas-vindas').textContent = 'Bem-vindo, ' + aluno.nome;
}

function mostrarRecado(recado) {
  document.querySelector('#recado').innerHTML = DOMPurify.sanitize(recado.texto);
}

async function entrar(matricula, senha) {
  const r = await fetch('https://portal.universidade.edu.br/api/login', {
    method: 'POST', credentials: 'include',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ matricula, senha })
  });
  if (!r.ok) throw new Error('Falha no login');
}

const bytes = crypto.getRandomValues(new Uint8Array(16));

window.addEventListener('message', (e) => {
  if (e.origin !== 'https://chat.universidade.edu.br') return;
  if (e.data?.tipo === 'abrir-chat') abrirChat();
});
` },
{ name: 'Mural.vue', content: `<template>
  <article v-for="post in posts" :key="post.id">
    <h3>{{ post.titulo }}</h3>
    <p>{{ post.conteudo }}</p>
  </article>
</template>

<script>
export default { props: ['posts'] };
<\/script>
` },
{ name: 'boletim.hbs', content: `<h1>Boletim de {{aluno.nome}}</h1>
<p>Turma: {{aluno.turma}}</p>
<p>Observações do professor: {{observacoes}}</p>
` }
  ] },
  safe: { nome: 'API de notas corrigida', files: [
{ name: 'server.js', content: `// A mesma API de notas, com as correções aplicadas
require('dotenv').config();
const express = require('express');
const helmet = require('helmet');
const cors = require('cors');
const rateLimit = require('express-rate-limit');
const mongoose = require('mongoose');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcrypt');
const { z } = require('zod');
const { Aluno, Nota } = require('./models');

const app = express();
app.use(helmet());
app.use(express.json({ limit: '50kb' }));
app.use(cors({ origin: ['https://portal.universidade.edu.br'], credentials: true }));
mongoose.connect(process.env.MONGODB_URI);

const limiteLogin = rateLimit({ windowMs: 15 * 60 * 1000, max: 5 });
const Login = z.object({ matricula: z.string().regex(/^\\d{8}$/), senha: z.string().min(8).max(128) });
const NovaNota = z.object({ valor: z.number().min(0).max(10) });

function autenticar(req, res, next) {
  try {
    req.user = jwt.verify(req.cookies.sessao, process.env.JWT_SECRET, { algorithms: ['HS256'] });
    next();
  } catch {
    res.status(401).json({ erro: 'Sessão inválida' });
  }
}

const exigirPerfil = perfil => (req, res, next) => (req.user.perfil === perfil ? next() : res.status(403).end());

app.post('/login', limiteLogin, async (req, res) => {
  const dados = Login.safeParse(req.body);
  if (!dados.success) return res.status(400).json({ erro: 'Dados inválidos' });
  const aluno = await Aluno.findOne({ matricula: String(dados.data.matricula) });
  if (!aluno || !(await bcrypt.compare(dados.data.senha, aluno.senhaHash))) return res.status(401).end();
  const token = jwt.sign({ sub: aluno.id, perfil: aluno.perfil }, process.env.JWT_SECRET, { algorithm: 'HS256', expiresIn: '2h' });
  res.cookie('sessao', token, { httpOnly: true, secure: true, sameSite: 'strict' });
  res.json({ ok: true });
});

app.get('/boletim/:alunoId', autenticar, async (req, res) => {
  if (req.user.perfil === 'aluno' && req.user.sub !== req.params.alunoId) return res.status(403).end();
  const aluno = await Aluno.findById(req.params.alunoId).populate('notas');
  res.json(aluno);
});

app.put('/notas/:id', autenticar, exigirPerfil('professor'), async (req, res) => {
  const dados = NovaNota.safeParse(req.body);
  if (!dados.success) return res.status(400).end();
  await Nota.findOneAndUpdate({ _id: String(req.params.id), professor: req.user.sub }, { valor: dados.data.valor });
  res.status(204).end();
});

app.use((err, req, res, next) => {
  console.error(err);
  res.status(500).json({ erro: 'Erro interno' });
});

app.listen(process.env.PORT || 8080);
` }
  ] }
};
export default SAMPLES;
