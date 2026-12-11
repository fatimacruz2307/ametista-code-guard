/* CodeGuard — motor de regras para JavaScript/Node (sem dependências) */
const CG = (() => {
  const SEV_RANK = { critica: 4, alta: 3, media: 2, baixa: 1 };
  const SEV_LABEL = { critica: 'Crítica', alta: 'Alta', media: 'Média', baixa: 'Baixa' };
  const OWASP = {
    A01: 'A01:2025 Quebra de controle de acesso',
    A02: 'A02:2025 Configuração de segurança incorreta',
    A03: 'A03:2025 Falhas na cadeia de suprimentos de software',
    A04: 'A04:2025 Falhas criptográficas',
    A05: 'A05:2025 Injeção',
    A06: 'A06:2025 Design inseguro',
    A07: 'A07:2025 Falhas de autenticação',
    A08: 'A08:2025 Falhas de integridade de software ou dados',
    A09: 'A09:2025 Falhas de registro e alerta',
    A10: 'A10:2025 Tratamento incorreto de condições excepcionais'
  };

  /* ---------- pré-processamento ---------- */
  function kindOf(name) {
    const n = name.toLowerCase();
    const base = n.split('/').pop();
    if (base === 'package.json') return 'pkg';
    if (base.startsWith('.env')) return 'env';
    if (/\.(m|c)?(j|t)sx?$/.test(n) || /\.(vue|svelte)$/.test(n)) return 'js';
    if (/\.(ejs|hbs|handlebars|pug|jade|html?|njk|mustache)$/.test(n)) return 'tpl';
    if (/\.json$/.test(n)) return 'json';
    return 'js';
  }

  // Remove comentários mantendo posições; gera também uma visão sem conteúdo de strings.
  function prep(src) {
    let code = '', nostr = '', st = null, i = 0, depth = 0;
    const n = src.length;
    const push = (a, b) => { code += a; nostr += b === undefined ? a : b; };
    while (i < n) {
      const c = src[i], d = src[i + 1];
      if (st === null) {
        if (c === '/' && d === '/') { st = 'lc'; push('  '); i += 2; continue; }
        if (c === '/' && d === '*') { st = 'bc'; push('  '); i += 2; continue; }
        if (c === "'") st = 'sq'; else if (c === '"') st = 'dq'; else if (c === '`') st = 'bt';
        push(c); i++; continue;
      }
      if (st === 'lc') { if (c === '\n') { st = null; push('\n'); } else push(' '); i++; continue; }
      if (st === 'bc') {
        if (c === '*' && d === '/') { st = null; push('  '); i += 2; continue; }
        push(c === '\n' ? '\n' : ' '); i++; continue;
      }
      if (st === 'interp') {
        if (c === '{') depth++;
        if (c === '}') { depth--; if (depth === 0) { st = 'bt'; push(c); i++; continue; } }
        push(c); i++; continue;
      }
      if (c === '\\') { push(c + (d || ''), d === '\n' ? ' \n' : '  '); i += 2; continue; }
      if (c === '\n' && st !== 'bt') { st = null; push('\n'); i++; continue; }
      if ((st === 'sq' && c === "'") || (st === 'dq' && c === '"') || (st === 'bt' && c === '`')) { st = null; push(c); i++; continue; }
      if (st === 'bt' && c === '$' && d === '{') { st = 'interp'; depth = 1; push('${'); i += 2; continue; }
      push(c, c === '\n' ? '\n' : ' '); i++;
    }
    return { code, nostr };
  }

  /* ---------- rastreamento simples de entrada do usuário ---------- */
  const SRC = /\b(?:req|request)\.(?:body|query|params|headers|cookies|signedCookies|files?)\b|\b(?:req|request)\.(?:get|header|param)\s*\(|\bctx\.(?:query|params|headers|request\.(?:body|query))\b|\b(?:window\.|document\.)?location\.(?:search|hash|href)\b|\bdocument\.(?:URL|documentURI|referrer)\b|\bwindow\.name\b|\bnew\s+URLSearchParams\s*\(\s*(?:window\.)?location|\bprocess\.argv\b/;
  const SANIT = /\b(?:escape\w*|sanitize\w*|DOMPurify|xss|validator\.\w+|encodeURI(?:Component)?|parseInt|parseFloat|Number|Boolean|path\.basename|isValidObjectId|uuidValidate|he\.encode)\s*\(/;
  const DBCALL = /\b(?:await\s+)?[\w$.]+\.(?:find\w*|query|execute|exec|all|count\w*|create|save|update\w*|delete\w*|aggregate)\s*\(/;

  function extractIds(pat) {
    return pat.replace(/^[{[]|[}\]]$/g, '').split(',').map(p => {
      p = p.split('=')[0].trim().replace(/^\.\.\./, '');
      if (p.includes(':')) p = p.split(':')[1].trim();
      return p;
    }).filter(p => /^[A-Za-z_$][\w$]*$/.test(p));
  }
  const esc = s => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  function namesRe(names) {
    if (!names.size) return null;
    return new RegExp('(?<![\\w$.])(?:' + [...names].map(esc).join('|') + ')(?![\\w$])');
  }
  function computeTaint(code) {
    const names = new Set();
    for (let pass = 0; pass < 4; pass++) {
      let added = false;
      const re = namesRe(names);
      for (const l of code) {
        const m = /\b(?:const|let|var)\s+(\{[^}]*\}|\[[^\]]*\]|[A-Za-z_$][\w$]*)\s*=\s*(.+)$/.exec(l);
        if (!m) continue;
        const rhs = m[2];
        if (SANIT.test(rhs)) continue;
        const direct = SRC.test(rhs);
        if (!direct && !(re && re.test(rhs))) continue;
        if (!direct && DBCALL.test(rhs)) continue; // resultado de banco não é tratado como entrada direta
        const ids = /^[{[]/.test(m[1]) ? extractIds(m[1]) : [m[1]];
        for (const id of ids) if (!names.has(id)) { names.add(id); added = true; }
      }
      if (!added) break;
    }
    return names;
  }
  function tainted(ctx, s) {
    if (!s) return false;
    if (SANIT.test(s)) return false;
    return SRC.test(s) || (!!ctx.taintRe && ctx.taintRe.test(s));
  }
  const win = (ctx, a, b) => ctx.lines.code.slice(Math.max(0, a), Math.min(ctx.lines.code.length, b + 1)).join('\n');
  const isLiteral = s => /^\s*(?:(['"])[^'"]*\1|`[^`$]*`)\s*[;,)]?\s*$/.test(s);
  const hasInterp = s => /`[^`]*\$\{/.test(s);
  const hasConcat = s => /(['"`])\s*\+\s*[A-Za-z_$(]|[\w$)\]]\s*\+\s*(['"`])/.test(s);
  const mask = v => v.length <= 4 ? '••••' : v.slice(0, 3) + '•'.repeat(Math.min(10, v.length - 3));

  /* ---------- nomes reconhecidos de middleware de autenticação ---------- */
  const AUTH_BASE = ['auth', 'authenticate', 'authenticated', 'authMiddleware', 'requireAuth', 'ensureAuthenticated', 'ensureAuth', 'ensureLoggedIn', 'isAuthenticated', 'isAuth', 'isLoggedIn', 'requireLogin', 'loggedIn', 'verifyToken', 'verifyJWT', 'verifyJwt', 'checkJwt', 'jwtAuth', 'protect', 'authorize', 'requireRole', 'hasRole', 'checkRole', 'isAdmin', 'requireAdmin', 'adminOnly', 'onlyAdmin', 'guard', 'authGuard', 'requireUser', 'withAuth', 'checkAuth', 'validateToken',
    'autenticar', 'autenticado', 'autenticacao', 'verificarToken', 'validarToken', 'exigirLogin', 'exigirAutenticacao', 'requerAutenticacao', 'exigirPapel', 'exigirPerfil', 'exigirAdmin', 'apenasAdmin', 'protegerRota', 'checarAuth', 'verificarAuth'];
  let authRe;
  function setAuthNames(extra) {
    const all = AUTH_BASE.concat(extra || []).filter(Boolean).map(esc);
    authRe = new RegExp('\\bpassport\\.authenticate\\b|(?<![\\w$.])(?:' + all.join('|') + ')(?![\\w$])(?!\\s*\\.)|\\w*(?:Auth|auth)(?:Middleware|Guard|Required|Check)\\b');
  }
  setAuthNames([]);

  /* ---------- catálogo de regras ---------- */
  const R = [];
  const rule = r => { R.push(Object.assign({ kinds: ['js'], enabled: true }, r)); };

  // Segredos
  rule({
    id: 'CG-SEC-01', group: 'secret', title: 'Segredo ou senha hardcoded', sev: 'alta', owasp: 'A07', cwe: [798], area: 'Segredos',
    desc: 'Uma senha, chave ou token aparece escrita diretamente no código. Quem tiver acesso ao repositório, a um build ou ao bundle do front-end passa a ter a credencial, e trocá-la exige um novo deploy.',
    fix: 'Leia o valor de uma variável de ambiente ou de um cofre de segredos (Vault, AWS Secrets Manager, Azure Key Vault), revogue a credencial exposta e remova-a do histórico do Git.',
    bad: "const db = mysql.createConnection({ password: 'Admin@2024' });",
    good: 'const db = mysql.createConnection({ password: process.env.DB_PASSWORD });',
    check(L) {
      const c = L.code;
      const KEY = '(?:password|passwd|pwd|secret|api_?key|apikey|access_?key|auth_?token|token|private_?key|client_?secret|senha|chave|credential)';
      const m = new RegExp('(["\']?)([\\w$-]*' + KEY + '[\\w$-]*)\\1\\s*[:=]\\s*([\'"`])([^\'"`\\n]{4,})\\3', 'i').exec(c)
        || new RegExp('\\b([\\w$.]*(?:password|senha|pwd|secret|token)[\\w$]*)\\s*[!=]==?\\s*([\'"`])([^\'"`\\n]{3,})\\2', 'i').exec(c);
      if (!m) return;
      const v = m[4] !== undefined ? m[4] : m[3];
      if (/^(?:<.*>|\$\{|\*+|x{3,}|https?:\/\/|\/|bearer|basic|string|text|password|senha|hidden|required|true|false|null|undefined|number)$/i.test(v) || /^\$\{|^https?:|^\//i.test(v)) return;
      if (/\s{2,}/.test(v) || v.split(' ').length > 3) return; // frase, não segredo
      if (/^credentials$/i.test(m[2] || m[1]) && /^(?:include|same-origin|omit)$/.test(v)) return; // opção do fetch(), não credencial
      return { msg: `Valor literal atribuído a "${m[2] || m[1]}" (${mask(v)})`, secret: v };
    }
  });
  rule({
    id: 'CG-SEC-02', group: 'secret', title: 'Chave de serviço conhecida exposta', sev: 'critica', owasp: 'A07', cwe: [798], area: 'Segredos', kinds: ['js', 'json', 'tpl', 'env', 'pkg'],
    desc: 'O texto tem o formato de uma credencial real de provedor (AWS, GitHub, Stripe, Google, Slack, OpenAI) ou de uma chave privada. Chaves assim são varridas automaticamente em repositórios públicos e usadas em poucos minutos.',
    fix: 'Revogue a chave no painel do provedor imediatamente, gere outra e guarde-a fora do código. Ative a varredura de segredos no repositório (ex.: GitHub secret scanning, gitleaks).',
    bad: "const stripe = require('stripe')('sk_live_51Hx...');",
    good: "const stripe = require('stripe')(process.env.STRIPE_SECRET_KEY);",
    check(L) {
      const pats = [
        [/AKIA[0-9A-Z]{16}/, 'Access key da AWS'], [/gh[pousr]_[A-Za-z0-9]{36,}/, 'Token do GitHub'], [/xox[baprs]-[A-Za-z0-9-]{10,}/, 'Token do Slack'],
        [/sk_live_[0-9a-zA-Z]{20,}/, 'Chave secreta do Stripe'], [/AIza[0-9A-Za-z_\-]{35}/, 'Chave de API do Google'],
        [/-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY/, 'Chave privada'], [/\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{32,}/, 'Chave de API de IA'],
        [/\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/, 'Token JWT']
      ];
      for (const [re, nome] of pats) { const m = re.exec(L.raw); if (m) return { msg: `${nome} no código (${mask(m[0])})`, secret: m[0] }; }
    }
  });
  rule({
    id: 'CG-SEC-03', group: 'secret', title: 'Credenciais em string de conexão', sev: 'alta', owasp: 'A07', cwe: [798], area: 'Segredos', kinds: ['js', 'json', 'env', 'tpl'],
    desc: 'A URL de conexão com banco ou fila inclui usuário e senha. Ela costuma aparecer em logs, mensagens de erro e no histórico do repositório.',
    fix: 'Monte a URL a partir de variáveis de ambiente ou passe usuário e senha como opções separadas vindas do ambiente.',
    bad: "mongoose.connect('mongodb://admin:s3nha@db:27017/app');",
    good: 'mongoose.connect(process.env.MONGODB_URI);',
    check(L, ctx) {
      if (ctx.kind === 'env') return;
      const m = /\b(?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql|mariadb|redis|amqps?|mssql):\/\/[^\s:'"`\/@]+:([^\s@'"`\/]+)@/i.exec(L.raw);
      if (m && !/^\$|^\$\{/.test(m[1])) return { msg: `Senha embutida na URL de conexão (${mask(m[1])})`, secret: m[1] };
    }
  });
  rule({
    id: 'CG-SEC-04', title: 'Segredo em arquivo .env', sev: 'baixa', owasp: 'A02', cwe: [538], area: 'Segredos', kinds: ['env'],
    desc: 'Arquivos .env são o lugar certo para segredos locais, mas não podem ir para o repositório nem para imagens de contêiner.',
    fix: 'Confirme que .env está no .gitignore e no .dockerignore. Versione apenas um .env.example com valores fictícios.',
    bad: 'DB_PASSWORD=Admin@2024   # arquivo versionado', good: 'DB_PASSWORD=        # em .env.example, sem valor real',
    check(L) {
      const m = /^\s*([A-Z0-9_]*(?:SECRET|PASSWORD|PASS|TOKEN|KEY|PRIVATE)[A-Z0-9_]*)\s*=\s*(\S+)/.exec(L.raw);
      if (m && m[2].length > 2) return { msg: `${m[1]} definido com valor (${mask(m[2])}); garanta que o arquivo não é versionado`, secret: m[2] };
    }
  });

  // Autenticação
  rule({
    id: 'CG-AUTH-01', group: 'secret', title: 'Chave de assinatura JWT no código', sev: 'alta', owasp: 'A04', cwe: [321], area: 'Autenticação',
    desc: 'O segredo usado para assinar tokens JWT está fixo no código. Quem o conhecer consegue forjar tokens válidos para qualquer usuário, inclusive administradores.',
    fix: 'Use um segredo longo e aleatório (32+ bytes) vindo do ambiente ou um par de chaves RS256/ES256, e troque-o se já foi versionado.',
    bad: "jwt.sign({ id: user.id }, 'segredo123');",
    good: "jwt.sign({ sub: user.id }, process.env.JWT_SECRET, { expiresIn: '1h' });",
    check(L, ctx, i) {
      if (!/\bjwt\.(?:sign|verify)\s*\(/.test(L.code)) return;
      const w = win(ctx, i, i + 3);
      const start = w.search(/\bjwt\.(?:sign|verify)\s*\(/);
      const open = w.indexOf('(', start);
      let depth = 0, arg = 0, buf = '', q = null;
      for (let k = open + 1; k < w.length; k++) {
        const ch = w[k];
        if (q) { buf += ch; if (ch === q && w[k - 1] !== '\\') q = null; continue; }
        if (ch === "'" || ch === '"' || ch === '`') { q = ch; buf += ch; continue; }
        if ('([{'.includes(ch)) depth++;
        if (')]}'.includes(ch)) { if (depth === 0) break; depth--; }
        if (ch === ',' && depth === 0) { if (arg === 1) break; arg++; buf = ''; continue; }
        if (arg === 1) buf += ch;
      }
      const a2 = buf.trim();
      const lit = /^(['"`])([^'"`$]+)\1$/.exec(a2);
      if (lit) return { msg: `Segredo do JWT escrito no código (${mask(lit[2])})`, secret: lit[2] };
      if (/^[A-Za-z_$][\w$]*$/.test(a2) && ctx.consts[a2]) return { msg: `Segredo do JWT vem da constante ${a2}, definida como texto fixo (${mask(ctx.consts[a2])})`, secret: ctx.consts[a2] };
    }
  });
  rule({
    id: 'CG-AUTH-02', title: 'Uso inseguro de JWT', sev: 'media', owasp: 'A07', cwe: [347, 613], area: 'Autenticação',
    desc: 'Tokens JWT só protegem algo se a assinatura, o algoritmo e a expiração forem verificados. jwt.decode() apenas lê o conteúdo; aceitar o algoritmo "none" ou ignorar a expiração permite usar tokens forjados ou antigos.',
    fix: 'Autentique sempre com jwt.verify(), fixe o algoritmo (algorithms: [\'HS256\']) e defina expiresIn ao emitir o token.',
    bad: 'const dados = jwt.decode(token);  // não verifica assinatura',
    good: "const dados = jwt.verify(token, process.env.JWT_SECRET, { algorithms: ['HS256'] });",
    check(L, ctx, i) {
      const c = L.code, out = [];
      if (/\bjwt\.decode\s*\(/.test(c)) out.push({ sev: 'alta', msg: 'jwt.decode() não verifica a assinatura; não use o resultado para autenticar' });
      if (/algorithms\s*:\s*\[[^\]]*['"]none['"]/i.test(c)) out.push({ sev: 'critica', msg: 'Algoritmo "none" aceito na verificação do token' });
      if (/ignoreExpiration\s*:\s*true/.test(c)) out.push({ msg: 'Expiração do token ignorada (ignoreExpiration: true)' });
      if (/\bjwt\.verify\s*\(/.test(c) && !/algorithms/.test(win(ctx, i, i + 3))) out.push({ sev: 'baixa', msg: 'jwt.verify() sem a opção algorithms; fixe o algoritmo esperado' });
      if (/\bjwt\.sign\s*\(/.test(c) && !/expiresIn|\bexp\s*:/.test(win(ctx, i, i + 3))) out.push({ sev: 'baixa', msg: 'Token emitido sem expiração (expiresIn)' });
      return out;
    }
  });
  rule({
    id: 'CG-AUTH-03', title: 'Senha tratada em texto puro', sev: 'alta', owasp: 'A04', cwe: [256, 522], area: 'Autenticação',
    desc: 'A senha é comparada ou gravada sem hash. Um vazamento do banco expõe todas as senhas, e muitos usuários repetem a mesma senha em outros serviços.',
    fix: 'Grave apenas o hash da senha com bcrypt, scrypt ou Argon2 e compare com bcrypt.compare(), que também evita ataques de tempo.',
    bad: 'if (usuario.senha !== req.body.senha) { ... }',
    good: 'if (!(await bcrypt.compare(req.body.senha, usuario.senhaHash))) { ... }',
    check(L) {
      const c = L.code;
      if (/bcrypt|argon|scrypt|compare|hash/i.test(c)) return;
      if (/\.(?:password|senha|pwd|passwd)\b\s*[!=]==?|[!=]==?\s*[\w$.]*\.(?:password|senha|pwd|passwd)\b/i.test(c)) return { msg: 'Comparação direta de senha, sem hash' };
      if (/\b(?:password|senha)\s*:\s*(?:req\.body\.(?:password|senha)|password|senha)\s*(?:[,}]|$)/i.test(c)) return { msg: 'Senha da requisição usada ou gravada sem hash' };
    }
  });
  rule({
    id: 'CG-AUTH-04', title: 'Login sem limite de tentativas', sev: 'media', owasp: 'A07', cwe: [307], area: 'Autenticação', project: true,
    desc: 'Não há limitação de tentativas no projeto e existe uma rota de login. Sem isso, ataques de força bruta e credential stuffing podem testar milhares de senhas.',
    fix: 'Aplique um limitador (express-rate-limit, rate-limiter-flexible) na rota de login e considere bloqueio progressivo por conta e por IP.',
    bad: "app.post('/login', async (req, res) => { ... });",
    good: "const limiter = rateLimit({ windowMs: 15 * 60 * 1000, max: 10 });\napp.post('/login', limiter, async (req, res) => { ... });"
  });

  // Controle de acesso
  rule({
    id: 'CG-AC-01', title: 'Rota sensível sem autenticação', sev: 'alta', owasp: 'A01', cwe: [862, 306], area: 'Controle de acesso', project: true,
    desc: 'A rota altera dados ou expõe uma área sensível e nenhum middleware de autenticação foi encontrado nela, em um app.use() anterior ou numa checagem de req.user no início do handler.',
    fix: 'Proteja a rota com o middleware de autenticação e, se for área administrativa, também com uma checagem de papel. Se ela for pública de propósito, marque a linha com // codeguard-ignore CG-AC-01.',
    bad: "app.delete('/admin/usuarios/:id', (req, res) => { ... });",
    good: "app.delete('/admin/usuarios/:id', autenticar, exigirPapel('admin'), (req, res) => { ... });"
  });
  rule({
    id: 'CG-AC-02', title: 'Permissão decidida por dado do cliente', sev: 'alta', owasp: 'A01', cwe: [807, 639], area: 'Controle de acesso',
    desc: 'O papel ou a permissão do usuário vem do corpo, da query, de um cabeçalho ou do localStorage, que o cliente controla. Basta enviar isAdmin=true para escalar privilégio.',
    fix: 'Decida permissões apenas com dados do servidor: o usuário autenticado (req.user, vindo de um token verificado) e o papel guardado no banco.',
    bad: 'if (req.body.isAdmin) { ... }', good: "if (req.user.role === 'admin') { ... }",
    check(L) {
      const c = L.code;
      if (/\breq\.(?:body|query|headers|cookies|params)(?:\.|\[\s*['"])(?:role|roles|isAdmin|is_admin|admin|perfil|papel|permission|permissions|permissao|nivel|level|x-role|x-user-role|x-admin|x-perfil|x-papel|userRole|tipo)\b/i.test(c))
        return { msg: 'Papel/permissão lido da requisição' };
      if (/localStorage\.getItem\s*\(\s*['"](?:role|isAdmin|admin|perfil|papel|permissao)['"]\s*\)/i.test(c))
        return { sev: 'media', msg: 'Permissão lida do localStorage; o usuário pode alterá-la' };
    }
  });
  rule({
    id: 'CG-AC-03', title: 'Possível acesso a objeto de outro usuário (IDOR)', sev: 'media', owasp: 'A01', cwe: [639], area: 'Controle de acesso',
    desc: 'O registro é buscado só pelo id que veio na URL, sem filtro pelo dono. Trocar o número na URL pode revelar ou alterar dados de outra pessoa.',
    fix: 'Inclua o usuário autenticado na consulta (where: { id, usuarioId: req.user.id }) ou verifique a posse do registro antes de responder.',
    bad: 'const pedido = await Pedido.findByPk(req.params.id);',
    good: 'const pedido = await Pedido.findOne({ where: { id: req.params.id, usuarioId: req.user.id } });',
    check(L, ctx, i) {
      const m = /\.(?:findById|findByPk|findOne|findUnique|findByIdAndUpdate|findByIdAndDelete|findByIdAndRemove|deleteOne|updateOne|destroy|getById)\s*\(([^;]*)/.exec(L.code);
      if (!m) return;
      if (!/\breq\.params\b|\b\w*[iI]d\b/.test(m[1]) || !tainted(ctx, m[1])) return;
      if (/req\.user|req\.auth|owner|dono|userId\s*:|usuarioId\s*:|user_id|usuario_id|session\.user|tenant|ctx\.state\.user/.test(win(ctx, i - 6, i + 4))) return;
      return { msg: 'Busca por id da requisição sem filtro pelo usuário autenticado' };
    }
  });
  rule({
    id: 'CG-AC-04', title: 'Atribuição em massa', sev: 'media', owasp: 'A08', cwe: [915], area: 'Controle de acesso',
    desc: 'O corpo inteiro da requisição é gravado no modelo. O cliente pode incluir campos que não deveria controlar, como role, saldo ou verificado.',
    fix: 'Copie somente os campos permitidos (lista explícita ou esquema de validação) antes de criar ou atualizar.',
    bad: 'await Usuario.create(req.body);',
    good: 'const { nome, email } = req.body;\nawait Usuario.create({ nome, email });',
    check(L) {
      const m = /(?:\.(?:create|insertOne|insertMany|updateOne|updateMany|findByIdAndUpdate|findOneAndUpdate|update|upsert|build|set)\s*\(|new\s+[A-Z][\w$]*\s*\(|Object\.assign\s*\()([^;]*)/.exec(L.code);
      if (m && /(?:\.\.\.)?\breq\.body\b(?![.\[])/.test(m[1])) return { msg: 'req.body inteiro repassado ao modelo' };
    }
  });

  // Injeção
  rule({
    id: 'CG-INJ-01', title: 'SQL montado com concatenação', sev: 'alta', owasp: 'A05', cwe: [89], area: 'Injeção',
    desc: 'A consulta SQL é construída juntando texto e valores. Se algum valor vier do usuário, ele pode alterar a consulta (ex.: \' OR 1=1 --) e ler ou apagar dados.',
    fix: 'Use consultas parametrizadas (? ou $1) ou o query builder/ORM, passando os valores separados do SQL.',
    bad: "db.query(\"SELECT * FROM produtos WHERE nome LIKE '%\" + busca + \"%'\");",
    good: "db.query('SELECT * FROM produtos WHERE nome LIKE ?', [`%${busca}%`]);",
    check(L, ctx, i) {
      const c = L.code;
      const SQL = /\b(?:SELECT\s[\s\S]*\bFROM|INSERT\s+INTO|UPDATE\s+[\w`"]+\s+SET|DELETE\s+FROM)\b|\bWHERE\s+[\w.`"]+\s*(?:=|LIKE|IN\b)/i;
      const tagged = /(?:\$queryRaw|\bsql|\bSQL|Prisma\.sql)\s*`/.test(c);
      if (SQL.test(c)) {
        if (tagged) return;
        if (!hasInterp(c) && !hasConcat(c)) return;
        const t = tainted(ctx, c);
        return { sev: t ? 'critica' : 'alta', msg: t ? 'Consulta SQL montada com dado da requisição' : 'Consulta SQL montada por concatenação; confira a origem dos valores' };
      }
      // template SQL de várias linhas
      if (/`\s*(?:SELECT|INSERT|UPDATE|DELETE)\b/i.test(c) && (c.split('`').length - 1) % 2 === 1 && !tagged) {
        const ls = ctx.lines.code;
        for (let j = i + 1; j < Math.min(ls.length, i + 15); j++) {
          if (ls[j].includes('${')) { const t = tainted(ctx, ls[j]); return { sev: t ? 'critica' : 'alta', msg: `Template SQL com interpolação na linha ${j + 1}` }; }
          if (ls[j].includes('`')) break;
        }
      }
    }
  });
  rule({
    id: 'CG-INJ-02', title: 'Injeção NoSQL', sev: 'alta', owasp: 'A05', cwe: [943], area: 'Injeção',
    desc: 'Valores da requisição entram direto no filtro do MongoDB. Um JSON como {"$ne": null} no lugar da senha faz o filtro aceitar qualquer valor; $where executa JavaScript no banco.',
    fix: 'Converta os campos para o tipo esperado (String(email)), valide com um esquema e use express-mongo-sanitize para remover operadores iniciados por $.',
    bad: 'Usuario.findOne({ email: req.body.email, senha: req.body.senha });',
    good: 'Usuario.findOne({ email: String(req.body.email) });  // e compare a senha com bcrypt',
    check(L, ctx) {
      if (!/mongoose|mongodb|MongoClient|\.collection\(/.test(ctx.all)) return;
      const c = L.code;
      if (/['"]?\$where['"]?\s*:/.test(c)) return { msg: 'Uso de $where executa JavaScript no banco' };
      const m = /\.(?:find|findOne|findOneAndUpdate|findOneAndDelete|updateOne|updateMany|deleteOne|deleteMany|countDocuments|aggregate)\s*\(\s*([^;]*)/.exec(c);
      if (!m) return;
      if (/^req\.(?:body|query)\b(?![.\[])/.test(m[1])) return { msg: 'Objeto inteiro da requisição usado como filtro' };
      if (/^\{/.test(m[1]) && tainted(ctx, m[1]) && !/String\(/.test(m[1])) return { sev: 'media', msg: 'Filtro com valores da requisição sem conversão de tipo (risco de operadores $ne, $gt)' };
    }
  });
  rule({
    id: 'CG-INJ-03', title: 'Execução de comando do sistema', sev: 'alta', owasp: 'A05', cwe: [78], area: 'Injeção',
    desc: 'Um comando de shell é montado com texto variável. Caracteres como ; | && permitem ao atacante executar outros comandos no servidor.',
    fix: 'Evite o shell: use execFile/spawn com a lista de argumentos separada, valide a entrada contra uma lista permitida e nunca passe shell: true.',
    bad: 'exec(`ping -c 1 ${req.body.host}`);',
    good: "if (!/^[a-z0-9.-]+$/i.test(host)) return res.status(400).end();\nexecFile('ping', ['-c', '1', host]);",
    check(L, ctx, i) {
      if (!/child_process/.test(ctx.all)) return;
      const m = /(?:^|[^.\w$]|\b(?:child_process|cp|childProcess)\.)(exec|execSync|spawn|spawnSync|execFile|execFileSync)\s*\(([^;]*)/.exec(L.code);
      if (!m) return;
      const a = m[2];
      if (tainted(ctx, a)) return { sev: 'critica', msg: `${m[1]}() com dado da requisição` };
      if (/^exec/.test(m[1]) && !/File/.test(m[1]) && (hasInterp(a) || hasConcat(a))) return { msg: `${m[1]}() com comando montado dinamicamente` };
      if (/shell\s*:\s*true/.test(win(ctx, i, i + 3))) return { sev: 'media', msg: `${m[1]}() com shell: true` };
    }
  });
  rule({
    id: 'CG-INJ-04', title: 'Execução dinâmica de código', sev: 'alta', owasp: 'A05', cwe: [95], area: 'Injeção',
    desc: 'eval(), new Function(), setTimeout com texto e o módulo vm executam strings como código. Com entrada do usuário, isso vira execução remota de código.',
    fix: 'Remova a execução dinâmica: use JSON.parse para dados, um mapa de funções permitidas para ações e uma biblioteca de expressões (ex.: mathjs) para cálculos.',
    bad: 'const resultado = eval(req.body.expressao);',
    good: "const resultado = math.evaluate(String(req.body.expressao));  // biblioteca sem acesso ao runtime",
    check(L, ctx) {
      const m = /(?<![.\w$])(eval)\s*\(|\bnew\s+(Function)\s*\(|(?<![.\w$])(setTimeout|setInterval)\s*\(\s*['"`]|\bvm\.(run\w*|compileFunction)\s*\(/.exec(L.nostr);
      if (!m) return;
      const nome = m[1] || m[2] || m[3] || 'vm.' + m[4];
      const t = tainted(ctx, L.code);
      return { sev: t ? 'critica' : (m[3] ? 'media' : 'alta'), msg: t ? `${nome}() com dado da requisição` : `${nome}() executa texto como código` };
    }
  });
  rule({
    id: 'CG-INJ-05', title: 'Caminho de arquivo controlado pelo usuário', sev: 'alta', owasp: 'A01', cwe: [22], area: 'Injeção',
    desc: 'Um nome de arquivo da requisição chega a uma operação de arquivo. Com ../ o atacante sai da pasta prevista e lê arquivos como .env ou /etc/passwd.',
    fix: 'Use path.basename() no nome recebido, resolva o caminho final e confirme que ele começa pela pasta permitida antes de abrir.',
    bad: "res.sendFile(path.join(__dirname, 'relatorios', req.params.arquivo));",
    good: "const base = path.resolve(__dirname, 'relatorios');\nconst alvo = path.resolve(base, path.basename(req.params.arquivo));\nif (!alvo.startsWith(base + path.sep)) return res.status(400).end();\nres.sendFile(alvo);",
    check(L, ctx) {
      const m = /\b(?:fs(?:\.promises)?\.(?:readFile|readFileSync|createReadStream|writeFile|writeFileSync|appendFile|unlink|unlinkSync|readdir|rm|stat)|res\.(?:sendFile|download)|(?<![.\w$])(?:readFile|writeFile|createReadStream))\s*\(([^;]*)/.exec(L.code);
      if (m && tainted(ctx, m[1])) return { msg: 'Operação de arquivo com caminho vindo da requisição' };
    }
  });
  rule({
    id: 'CG-INJ-06', title: 'Requisição a URL do usuário (SSRF)', sev: 'alta', owasp: 'A01', cwe: [918], area: 'Injeção',
    desc: 'O servidor faz uma requisição HTTP para uma URL que o usuário escolhe. Isso permite alcançar serviços internos, metadados da nuvem (169.254.169.254) e a rede da empresa.',
    fix: 'Aceite só destinos de uma lista permitida (host e esquema), bloqueie IPs privados após a resolução DNS e desative redirecionamentos automáticos.',
    bad: 'const r = await fetch(req.query.url);',
    good: "const u = new URL(req.query.url);\nif (!HOSTS_PERMITIDOS.has(u.hostname) || u.protocol !== 'https:') return res.status(400).end();\nconst r = await fetch(u, { redirect: 'error' });",
    check(L, ctx) {
      if (!/\breq\b|\bctx\.request\b/.test(ctx.all)) return;
      const m = /(?<![\w$.])(?:fetch|axios(?:\.(?:get|post|put|delete|request))?|got(?:\.\w+)?|needle|https?\.(?:get|request))\s*\(([^;]*)/.exec(L.code);
      if (m && tainted(ctx, m[1])) return { msg: 'Destino da requisição HTTP vem do usuário' };
    }
  });
  rule({
    id: 'CG-INJ-07', title: 'Redirecionamento aberto', sev: 'media', owasp: 'A01', cwe: [601], area: 'Injeção',
    desc: 'O destino do redirecionamento vem da requisição. Atacantes usam o domínio legítimo para levar a vítima a uma página de phishing.',
    fix: 'Redirecione apenas para caminhos relativos internos ou para uma lista de destinos permitidos.',
    bad: 'res.redirect(req.query.url);',
    good: "const destino = req.query.url;\nres.redirect(destino?.startsWith('/') && !destino.startsWith('//') ? destino : '/');",
    check(L, ctx) {
      const c = L.code;
      let m = /\bres\.redirect\s*\(([^;]*)/.exec(c);
      if (m && tainted(ctx, m[1])) return { msg: 'res.redirect() com destino da requisição' };
      m = /\b(?:window\.)?location(?:\.href)?\s*=(?!=)\s*([^;]+)/.exec(c);
      if (m && tainted(ctx, m[1])) return { msg: 'Navegação para URL vinda da própria URL ou de parâmetro' };
    }
  });

  // XSS
  rule({
    id: 'CG-XSS-01', title: 'HTML inserido no DOM sem sanitização', sev: 'media', owasp: 'A05', cwe: [79], area: 'Renderização',
    desc: 'innerHTML, outerHTML, insertAdjacentHTML, document.write e .html() interpretam o texto como HTML. Um valor com <img src=x onerror=...> executa script na página.',
    fix: 'Use textContent para texto. Se precisar de HTML, passe-o por DOMPurify.sanitize() antes de inserir.',
    bad: "titulo.innerHTML = 'Você buscou: ' + termo;",
    good: "titulo.textContent = 'Você buscou: ' + termo;",
    check(L, ctx) {
      const c = L.code;
      const m = /\.(?:innerHTML|outerHTML)\s*\+?=(?!=)\s*(.*)$/.exec(c) || /\binsertAdjacentHTML\s*\(\s*[^,]+,\s*(.*)$/.exec(c) || /\bdocument\.write(?:ln)?\s*\((.*)$/.exec(c) || /\.html\s*\(\s*([^)\s][^;]*)\)/.exec(c);
      if (!m || isLiteral(m[1]) || /DOMPurify|sanitize/.test(m[1])) return;
      const t = tainted(ctx, m[1]);
      return { sev: t ? 'alta' : 'media', msg: t ? 'Conteúdo da URL ou da requisição inserido como HTML' : 'Valor dinâmico inserido como HTML' };
    }
  });
  rule({
    id: 'CG-XSS-02', title: 'dangerouslySetInnerHTML sem sanitização', sev: 'media', owasp: 'A05', cwe: [79], area: 'Renderização',
    desc: 'O React escapa conteúdo por padrão; dangerouslySetInnerHTML desliga essa proteção. Se o HTML vier de usuários (comentários, perfis), ele executa script para todos que abrirem a página.',
    fix: 'Renderize como texto ({comentario.texto}) ou sanitize antes: __html: DOMPurify.sanitize(html).',
    bad: '<div dangerouslySetInnerHTML={{ __html: comentario.texto }} />',
    good: '<div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(comentario.texto) }} />',
    check(L, ctx) {
      const m = /dangerouslySetInnerHTML\s*=\s*\{\s*\{\s*__html\s*:\s*([^}]*)/.exec(L.code);
      if (!m || /DOMPurify|sanitize/i.test(m[1]) || isLiteral(m[1])) return;
      return tainted(ctx, m[1]) ? { sev: 'alta', msg: 'HTML vindo da URL renderizado sem sanitização' } : { msg: 'HTML dinâmico renderizado sem sanitização' };
    }
  });
  rule({
    id: 'CG-XSS-03', title: 'Entrada refletida na resposta (XSS refletido)', sev: 'alta', owasp: 'A05', cwe: [79], area: 'Renderização',
    desc: 'Um valor da requisição volta na resposta como HTML, sem escape. Um link com <script> no parâmetro executa código no navegador de quem clicar.',
    fix: 'Responda com res.json() ou renderize por um template com escape automático (<%= %> no EJS); para HTML manual, escape com uma biblioteca como he ou escape-html.',
    bad: 'res.send(`<h1>Resultados para ${busca}</h1>`);',
    good: "res.render('resultados', { busca });   // EJS: <%= busca %>",
    check(L, ctx) {
      const m = /\bres(?:\.status\([^)]*\))?\.(?:send|write|end)\s*\((.*)$/.exec(L.code);
      if (m && tainted(ctx, m[1])) return { msg: 'Valor da requisição devolvido como HTML sem escape' };
    }
  });
  rule({
    id: 'CG-XSS-04', title: 'Saída sem escape em template', sev: 'media', owasp: 'A05', cwe: [79], area: 'Renderização', kinds: ['js', 'tpl'],
    desc: 'A sintaxe usada imprime o valor como HTML bruto (EJS <%-, Handlebars {{{ }}}, Pug !=, Vue v-html, Svelte {@html}). Qualquer dado de usuário ali vira script.',
    fix: 'Use a forma com escape (<%= %>, {{ }}, =, interpolação normal) e reserve a forma bruta para HTML confiável e já sanitizado.',
    bad: '<h2>Olá, <%- usuario.nome %></h2>', good: '<h2>Olá, <%= usuario.nome %></h2>',
    check(L) {
      const r = L.raw;
      if (/<%-\s*(?!include\b)/.test(r)) return { msg: 'EJS <%- imprime HTML sem escape' };
      if (/\{\{\{\s*[^}]/.test(r)) return { msg: 'Handlebars {{{ }}} imprime HTML sem escape' };
      if (/\bv-html\s*=/.test(r)) return { msg: 'v-html renderiza HTML bruto' };
      if (/\{@html\s/.test(r)) return { msg: '{@html} renderiza HTML bruto' };
      if (/^\s*[\w.#-]*\s*!=\s*\w/.test(r) && /\.pug$|\.jade$/.test(L.file)) return { msg: 'Pug != imprime sem escape' };
    }
  });
  rule({
    id: 'CG-XSS-05', title: 'Link com URL dinâmica', sev: 'baixa', owasp: 'A05', cwe: [79], area: 'Renderização',
    desc: 'Um href recebe uma URL informada por usuários. URLs javascript: executam código quando clicadas.',
    fix: 'Aceite só http: e https: (new URL(valor).protocol) antes de usar a URL em links.',
    bad: '<a href={usuario.site}>Site</a>', good: "<a href={/^https?:\\/\\//.test(usuario.site) ? usuario.site : '#'}>Site</a>",
    check(L) {
      if (/['"`]\s*javascript:/i.test(L.code)) return { sev: 'media', msg: 'URL javascript: no código' };
      if (/\.(jsx|tsx)$/.test(L.file) && /\bhref\s*=\s*\{(?!\s*['"`])[^}]*\}/.test(L.code)) return { msg: 'href recebe valor dinâmico' };
    }
  });

  // Criptografia
  rule({
    id: 'CG-CRY-01', title: 'Hash inadequado para senhas', sev: 'media', owasp: 'A04', cwe: [328, 916], area: 'Criptografia',
    desc: 'MD5 e SHA-1 estão quebrados, e mesmo SHA-256 é rápido demais para senhas: uma GPU testa bilhões por segundo. Senhas precisam de um algoritmo lento e com sal.',
    fix: 'Use bcrypt (custo 12 ou mais), scrypt ou Argon2id para senhas. Para integridade de dados, prefira SHA-256 ou superior.',
    bad: "crypto.createHash('md5').update(senha).digest('hex');",
    good: 'const hash = await bcrypt.hash(senha, 12);',
    check(L, ctx, i) {
      const c = L.code;
      const pw = /password|senha|passwd|pwd/i.test(win(ctx, i - 1, i + 1));
      const m = /createHash\s*\(\s*['"](\w+)['"]/i.exec(c);
      if (m) {
        const fraco = /^(md5|md4|sha1)$/i.test(m[1]);
        if (fraco) return { sev: pw ? 'alta' : 'media', msg: `${m[1].toUpperCase()} ${pw ? 'usado em senha' : 'é considerado quebrado'}` };
        if (pw) return { msg: `${m[1]} sem sal usado para senha` };
      }
      const b = /bcrypt\w*\.(?:genSalt(?:Sync)?\s*\(\s*|hash(?:Sync)?\s*\([^,]+,\s*)(\d+)\s*[,)]/.exec(c);
      if (b && +b[1] < 10) return { sev: 'baixa', msg: `bcrypt com custo ${b[1]} (use 12 ou mais)` };
    }
  });
  rule({
    id: 'CG-CRY-02', title: 'Aleatoriedade previsível em valor de segurança', sev: 'media', owasp: 'A04', cwe: [338], area: 'Criptografia',
    desc: 'Math.random() não é criptograficamente seguro: seus valores podem ser previstos. Tokens, códigos de recuperação e cupons gerados assim podem ser adivinhados.',
    fix: 'Use crypto.randomBytes(), crypto.randomUUID() ou crypto.randomInt() no Node, e crypto.getRandomValues() no navegador.',
    bad: 'const codigo = Math.random().toString(36).slice(2, 8);',
    good: "const codigo = crypto.randomBytes(6).toString('hex');",
    check(L) {
      const c = L.code;
      if (/Math\.random\s*\(/.test(c) && /token|secret|senha|password|otp|c[oó]digo|codigo|code|salt|nonce|session|sess[aã]o|cupom|coupon|reset|chave|\bid\b|uuid/i.test(c.replace(/key\s*=\s*\{/g, '')))
        return { msg: 'Math.random() gerando valor sensível' };
    }
  });
  rule({
    id: 'CG-CRY-03', title: 'Cifra fraca ou obsoleta', sev: 'media', owasp: 'A04', cwe: [327], area: 'Criptografia',
    desc: 'crypto.createCipher() deriva a chave de forma fraca e não usa IV; modos ECB, DES e RC4 vazam padrões ou já foram quebrados.',
    fix: "Use crypto.createCipheriv('aes-256-gcm', chave, iv) com IV aleatório de 12 bytes por mensagem e verifique a tag de autenticação.",
    bad: "crypto.createCipher('aes-256-cbc', senha);",
    good: "const iv = crypto.randomBytes(12);\nconst c = crypto.createCipheriv('aes-256-gcm', chave, iv);",
    check(L) {
      const c = L.code;
      if (/\bcreateCipher\s*\(/.test(c)) return { msg: 'createCipher() está obsoleto e não usa IV' };
      const m = /['"]((?:aes-\d+-ecb)|des(?:-[\w]+)?|des3|rc4(?:-\w+)?|bf-\w+)['"]/i.exec(c);
      if (m && /cipher|crypt/i.test(c)) return { msg: `Algoritmo ${m[1]} é fraco` };
    }
  });
  rule({
    id: 'CG-CRY-04', title: 'Validação de certificado TLS desligada', sev: 'alta', owasp: 'A04', cwe: [295], area: 'Criptografia', kinds: ['js', 'env', 'pkg'],
    desc: 'Desativar a verificação do certificado permite que qualquer um no caminho da rede se passe pelo servidor e leia ou altere o tráfego (man-in-the-middle).',
    fix: 'Mantenha rejectUnauthorized ligado. Para certificados internos, informe a CA com a opção ca ou NODE_EXTRA_CA_CERTS.',
    bad: 'https.request({ host, rejectUnauthorized: false });',
    good: "https.request({ host, ca: fs.readFileSync('ca-interna.pem') });",
    check(L) {
      if (/rejectUnauthorized\s*:\s*false/.test(L.code)) return { msg: 'rejectUnauthorized: false' };
      if (/NODE_TLS_REJECT_UNAUTHORIZED['"]?\s*[=:]\s*['"]?0/.test(L.raw)) return { msg: 'NODE_TLS_REJECT_UNAUTHORIZED=0 desliga TLS no processo inteiro' };
    }
  });
  rule({
    id: 'CG-CRY-05', title: 'Comunicação sem criptografia (HTTP)', sev: 'baixa', owasp: 'A04', cwe: [319], area: 'Criptografia', kinds: ['js', 'json', 'env', 'tpl'],
    desc: 'Uma URL http:// externa trafega dados e credenciais em texto claro, legíveis por qualquer intermediário na rede.',
    fix: 'Use https:// e, no servidor, redirecione HTTP para HTTPS com HSTS habilitado.',
    bad: "fetch('http://api.loja.com.br/v1/produtos')", good: "fetch('https://api.loja.com.br/v1/produtos')",
    check(L) {
      const m = /['"`=]\s*(http:\/\/(?!localhost|127\.|0\.0\.0\.0|\[::1\]|www\.w3\.org|example\.|schemas?\.)[^\s'"`/:]+)/i.exec(L.code);
      if (m) return { msg: `Conexão sem TLS com ${m[1].replace('http://', '')}` };
    }
  });

  // Configuração
  rule({
    id: 'CG-CFG-01', title: 'CORS permissivo', sev: 'media', owasp: 'A02', cwe: [942], area: 'Configuração',
    desc: 'A política de CORS aceita qualquer origem. Com credentials: true e origem refletida, qualquer site pode fazer chamadas autenticadas em nome do usuário logado.',
    fix: 'Liste as origens permitidas explicitamente: cors({ origin: [\'https://app.empresa.com\'], credentials: true }).',
    bad: 'app.use(cors({ origin: true, credentials: true }));',
    good: "app.use(cors({ origin: ['https://app.empresa.com'], credentials: true }));",
    check(L, ctx, i) {
      const c = L.code;
      if (/\bcors\s*\(\s*\)/.test(c)) return { msg: 'cors() sem opções libera qualquer origem' };
      if (/origin\s*:\s*(['"`])\*\1/.test(c)) return { msg: 'origin: "*"' };
      if (/origin\s*:\s*true/.test(c)) return /credentials\s*:\s*true/.test(win(ctx, i - 3, i + 3)) ? { sev: 'alta', msg: 'Origem refletida com credentials: true' } : { msg: 'origin: true reflete qualquer origem' };
      if (/Access-Control-Allow-Origin['"]\s*,\s*['"]\*['"]/i.test(L.raw)) return { msg: 'Cabeçalho Access-Control-Allow-Origin: *' };
    }
  });
  rule({
    id: 'CG-CFG-02', title: 'Cookie de sessão sem proteções', sev: 'media', owasp: 'A02', cwe: [1004, 614], area: 'Configuração',
    desc: 'Sem httpOnly, o cookie pode ser lido por JavaScript (e roubado via XSS); sem secure, ele trafega em HTTP; sem sameSite, fica exposto a CSRF.',
    fix: "Defina { httpOnly: true, secure: true, sameSite: 'strict' } (ou 'lax') em cookies de sessão e de token.",
    bad: "res.cookie('token', token, { httpOnly: false });",
    good: "res.cookie('token', token, { httpOnly: true, secure: true, sameSite: 'strict' });",
    check(L, ctx, i) {
      const c = L.code, out = [];
      if (/httpOnly\s*:\s*false/i.test(c)) out.push({ msg: 'httpOnly: false deixa o cookie acessível a scripts' });
      if (/\bsecure\s*:\s*false/.test(c)) out.push({ msg: 'secure: false permite envio por HTTP' });
      if (/sameSite\s*:\s*['"]none['"]/i.test(c)) out.push({ sev: 'baixa', msg: "sameSite: 'none' envia o cookie em requisições de outros sites" });
      if (!out.length && /\bres\.cookie\s*\(/.test(c) && !/httpOnly/i.test(win(ctx, i, i + 3))) out.push({ sev: 'baixa', msg: 'Cookie criado sem httpOnly' });
      return out;
    }
  });
  rule({
    id: 'CG-CFG-03', title: 'Cabeçalhos de segurança ausentes', sev: 'baixa', owasp: 'A02', cwe: [693], area: 'Configuração', project: true,
    desc: 'O app Express não usa helmet nem define cabeçalhos como Content-Security-Policy, X-Content-Type-Options e Strict-Transport-Security, e ainda anuncia X-Powered-By: Express.',
    fix: 'Adicione app.use(helmet()) logo após criar o app e ajuste a CSP às origens que a aplicação usa.',
    bad: 'const app = express();', good: "const helmet = require('helmet');\nconst app = express();\napp.use(helmet());"
  });
  rule({
    id: 'CG-CFG-04', title: 'Detalhes de erro enviados ao cliente', sev: 'media', owasp: 'A10', cwe: [209], area: 'Configuração',
    desc: 'O objeto de erro, a mensagem interna ou o stack trace vão na resposta. Isso revela caminhos, versões, nomes de tabelas e consultas que ajudam um ataque.',
    fix: 'Registre o erro no servidor (com um id de correlação) e responda ao cliente com uma mensagem genérica.',
    bad: 'if (err) return res.status(500).send(err.stack);',
    good: "if (err) { logger.error({ err, reqId }); return res.status(500).json({ erro: 'Erro interno', reqId }); }",
    check(L) {
      const c = L.code;
      if (/\bres(?:\.status\([^)]*\))?\.(?:send|json|end|write)\s*\([^;]*\b(?:err|error|e|ex)\.stack\b/.test(c)) return { msg: 'Stack trace enviado na resposta' };
      if (/\bres(?:\.status\([^)]*\))?\.(?:send|json|end|write)\s*\(\s*(?:\{[^}]*\b(?:err|error|ex)\s*[,}]|(?:err|error|e|ex)\s*\))/.test(c)) return { msg: 'Objeto de erro enviado na resposta' };
      if (/\bres(?:\.status\([^)]*\))?\.(?:send|json|end|write)\s*\([^;]*\b(?:err|error|ex)\.message\b/.test(c)) return { sev: 'baixa', msg: 'Mensagem interna do erro enviada ao cliente' };
    }
  });
  rule({
    id: 'CG-CFG-05', title: 'Serviço exposto em todas as interfaces', sev: 'baixa', owasp: 'A02', cwe: [668], area: 'Configuração', kinds: ['js', 'pkg'],
    desc: 'O servidor ou o depurador escuta em 0.0.0.0, ou seja, em todas as interfaces de rede. O inspetor do Node exposto assim dá execução de código a quem alcançar a porta.',
    fix: 'Em desenvolvimento, escute em 127.0.0.1. Em produção, deixe só o proxy reverso exposto e nunca publique a porta do --inspect.',
    bad: "app.listen(3000, '0.0.0.0');", good: "app.listen(3000, '127.0.0.1');   // atrás do proxy reverso",
    check(L) {
      if (/--inspect(?:-brk)?=0\.0\.0\.0/.test(L.raw)) return { sev: 'media', msg: 'Depurador do Node (--inspect) aberto para a rede' };
      if (/\.listen\s*\([^)]*['"]0\.0\.0\.0['"]/.test(L.code)) return { msg: 'Servidor escutando em 0.0.0.0' };
    }
  });
  rule({
    id: 'CG-CFG-06', title: 'Token guardado no localStorage', sev: 'baixa', owasp: 'A07', cwe: [922], area: 'Configuração',
    desc: 'Qualquer script da página lê o localStorage. Se houver um XSS, o token de sessão é roubado e reutilizado de outro lugar.',
    fix: 'Prefira cookie httpOnly + secure + sameSite para a sessão; se usar token no cliente, mantenha-o em memória e com vida curta.',
    bad: "localStorage.setItem('authToken', token);", good: "// servidor: res.cookie('sessao', token, { httpOnly: true, secure: true, sameSite: 'strict' })",
    check(L) {
      if (/localStorage\.setItem\s*\(\s*['"`][^'"`]*(?:token|jwt|auth|session|sess[aã]o|senha|password)/i.test(L.code)) return { msg: 'Credencial gravada no localStorage' };
    }
  });

  // Validação, erros, logs e dependências
  rule({
    id: 'CG-VAL-01', title: 'Entrada usada sem validação de esquema', sev: 'baixa', owasp: 'A05', cwe: [20], area: 'Validação', project: true,
    desc: 'O arquivo usa req.body, req.query ou req.params, mas não importa nenhuma biblioteca de validação. Tipos, tamanhos e formatos inesperados chegam direto à lógica e ao banco.',
    fix: 'Valide cada entrada com um esquema (zod, joi, yup, express-validator) logo na entrada da rota e rejeite com 400 o que não se encaixar.',
    bad: 'const { email, senha } = req.body;',
    good: "const Login = z.object({ email: z.string().email(), senha: z.string().min(8).max(128) });\nconst dados = Login.parse(req.body);"
  });
  rule({
    id: 'CG-ERR-01', title: 'Erro silenciado', sev: 'baixa', owasp: 'A10', cwe: [390], area: 'Validação',
    desc: 'Um catch vazio esconde a falha. A aplicação segue em estado inconsistente e ninguém fica sabendo, o que também apaga rastros de ataques.',
    fix: 'Registre o erro, trate o caso previsto ou deixe-o propagar. Em operações de segurança, prefira falhar fechado.',
    bad: 'try { ... } catch (e) {}', good: "try { ... } catch (e) { logger.warn({ e }, 'falha ao ler config'); throw e; }",
    check(L, ctx, i) {
      const c = L.code;
      if (/catch\s*(?:\([^)]*\))?\s*\{\s*\}/.test(c) || /\.catch\s*\(\s*(?:\(\s*\w*\s*\)|\w+)\s*=>\s*\{\s*\}\s*\)/.test(c)) return { msg: 'Bloco catch vazio' };
      if (/catch\s*(?:\([^)]*\))?\s*\{\s*$/.test(c)) { const nx = ctx.lines.code.slice(i + 1).find(l => l.trim()); if (nx && /^\s*\}/.test(nx)) return { msg: 'Bloco catch vazio' }; }
    }
  });
  rule({
    id: 'CG-LOG-01', title: 'Dado sensível registrado em log', sev: 'baixa', owasp: 'A09', cwe: [532], area: 'Validação',
    desc: 'Senhas, tokens, documentos ou o corpo inteiro da requisição vão para o log, que costuma ter acesso mais amplo e retenção longa.',
    fix: 'Registre só o necessário (id do usuário, evento, resultado) e mascare campos sensíveis com o recurso de redact do logger (ex.: pino redact).',
    bad: "console.log('Falha de login', email, senha);", good: "logger.warn({ evento: 'login_falhou', email }, 'tentativa de login inválida');",
    check(L) {
      const m = /\b(?:console\.(?:log|info|debug|warn|error)|logger\.\w+|log\.\w+)\s*\((.*)$/.exec(L.code);
      if (m && /password|senha|passwd|token|secret|authorization|\bcpf\b|cart[aã]o|\bcard\b|cvv|req\.body\b|req\.headers\b/i.test(m[1])) return { msg: 'Possível credencial ou dado pessoal no log' };
    }
  });
  rule({
    id: 'CG-DEP-01', title: 'Dependência sem versão fixa ou de origem não confiável', sev: 'baixa', owasp: 'A03', cwe: [1104, 494], area: 'Dependências', kinds: ['pkg'],
    desc: 'Versões "*" ou "latest" instalam o que estiver publicado no momento, inclusive uma versão comprometida. Pacotes vindos de URL git/http não passam pelo registro nem pelo lockfile da mesma forma.',
    fix: 'Fixe faixas de versão, versione o package-lock.json, rode npm audit no CI e use HTTPS (ou o registro interno) para pacotes privados.',
    bad: '"jsonwebtoken": "latest"', good: '"jsonwebtoken": "^9.0.2"',
    check(L) {
      const m = /^\s*"([^"]+)"\s*:\s*"(\*|latest|x|)"\s*,?\s*$/.exec(L.raw);
      if (m && L.inDeps) return { msg: `${m[1]} com versão "${m[2] || 'vazia'}"` };
      const g = /^\s*"([^"]+)"\s*:\s*"((?:git\+)?http:\/\/[^"]+)"/.exec(L.raw);
      if (g && L.inDeps) return { sev: 'media', msg: `${g[1]} baixado por HTTP sem TLS` };
      const s = /"(?:pre|post)?install"\s*:\s*"[^"]*(?:curl|wget)[^"]*"/.exec(L.raw);
      if (s) return { sev: 'media', msg: 'Script de instalação baixa conteúdo externo' };
    }
  });

  /* ---------- análise de projeto (rotas, configurações globais) ---------- */
  const ROUTE = /\b([A-Za-z_$][\w$]*)\.(get|post|put|patch|delete|all)\s*\(\s*(['"`])([^'"`]*)\3\s*,/;
  const NOT_ROUTER = /^(?:axios|http|https|request|superagent|got|client|instance|\$http|ky|needle|cache|map|params|searchParams|headers|localStorage|sessionStorage|redis|store|config|process|res|response|req|fetch|api)$/;
  const PUBLIC = /^(?:$|login|signin|sign-in|signup|sign-up|register|registrar|cadastro|cadastrar|entrar|logout|sair|health\w*|status|ping|public|static|assets|docs?|swagger|forgot\w*|reset\w*|esqueci\w*|recuperar\w*|callback|webhooks?|favicon|robots)(?:\/|$)/i;
  const SENS_HIGH = /admin|internal|interno|debug|config|metrics|console|manage|gerenci/i;
  const SENS = /user|usuario|account|conta|profile|perfil|order|pedido|payment|pagamento|export|upload|token|key|chave|secret|report|relatorio|cliente|invoice|fatura|diagnostic|nota|boletim|matricula|aluno|professor|historico/i;

  function routesOf(ctx) {
    const code = ctx.lines.code, uses = [], routes = [];
    code.forEach((l, i) => {
      const u = /\b([A-Za-z_$][\w$]*)\.use\s*\(\s*(?:(['"`])([^'"`]*)\2\s*,)?(.*)$/.exec(l);
      if (u && authRe.test(u[4])) uses.push({ obj: u[1], prefix: u[3] || '', rest: u[4], line: i });
    });
    const expressy = /express|Router\s*\(/.test(ctx.all);
    code.forEach((l, i) => {
      const m = ROUTE.exec(l);
      if (!m) return;
      const [, obj, method, , p] = m;
      if (NOT_ROUTER.test(obj) || !/^[/*]/.test(p)) return;
      if (!/^(?:app|router|\w*[Rr]outer|server|routes|r|api\w*)$/.test(obj) && !expressy) return;
      let rest = l.slice(m.index + m[0].length), j = i, handlerAt = -1;
      const H = /(?:async\s*)?\(\s*(?:req|request|ctx|\{)\b|\b(?:req|request)\s*=>|function\s*[\w$]*\s*\(\s*(?:req|ctx)\b/;
      let buf = rest;
      while (true) { const h = H.exec(buf); if (h) { handlerAt = h.index; break; } if (j >= i + 3 || j + 1 >= code.length) break; j++; buf += '\n' + code[j]; }
      const mw = handlerAt >= 0 ? buf.slice(0, handlerAt) : buf;
      const body = win(ctx, j, j + 8);
      let how = null;
      if (authRe.test(mw)) how = (mw.match(authRe) || [''])[0];
      else {
        const g = uses.find(u => u.line < i && ((u.obj === obj && (!u.prefix || p.startsWith(u.prefix))) || new RegExp('\\b' + esc(obj) + '\\b').test(u.rest)));
        if (g) how = 'app.use() linha ' + (g.line + 1);
        else if (/if\s*\(\s*!\s*req\.(?:user|session\.\w*[uU]s\w*|isAuthenticated\(\))|req\.isAuthenticated\(\)|ctx\.state\.user/.test(body)) how = 'checagem no handler';
      }
      const norm = p.replace(/^\/(?:api\/)?(?:v\d+\/)?/, '');
      routes.push({ file: ctx.file.name, line: i, method: method.toUpperCase(), path: p, how, isPublic: PUBLIC.test(norm), obj });
    });
    return routes;
  }

  function analyze(files, opts = {}) {
    setAuthNames(opts.authNames || []);
    const disabled = new Set(opts.disabled || []);
    const ctxs = files.map(f => {
      const raw = f.content.replace(/\r\n?/g, '\n');
      const kind = kindOf(f.name);
      const p = kind === 'js' ? prep(raw) : { code: raw, nostr: raw };
      const lines = { raw: raw.split('\n'), code: p.code.split('\n'), nostr: p.nostr.split('\n') };
      const names = kind === 'js' ? computeTaint(lines.code) : new Set();
      const consts = {};
      lines.code.forEach(l => { const m = /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(['"`])([^'"`$]{4,})\2\s*;?\s*$/.exec(l); if (m && /secret|key|chave|segredo/i.test(m[1])) consts[m[1]] = m[3]; });
      return { file: f, kind, lines, taint: names, taintRe: namesRe(names), consts, all: p.code };
    });
    const out = [];
    const add = (ctx, r, i, res) => {
      const sup = [ctx.lines.raw[i] || '', ctx.lines.raw[i - 1] || ''].map(l => /codeguard-ignore(?:[ \t]+([\w\-, \t]+))?/.exec(l)).find(Boolean);
      if (sup && (!sup[1] || sup[1].split(/[\s,]+/).includes(r.id))) return;
      out.push({ rule: r.id, file: ctx.file.name, line: i + 1, sev: res.sev || r.sev, msg: res.msg || r.title, secret: res.secret || null, code: (ctx.lines.raw[i] || '').trim() });
    };
    // regras de linha
    for (const ctx of ctxs) {
      let inDeps = false, depth = 0;
      ctx.lines.raw.forEach((raw, i) => {
        if (ctx.kind === 'pkg') {
          if (/"(?:dev|peer|optional)?[dD]ependencies"\s*:\s*\{/.test(raw)) { inDeps = true; depth = 0; }
          else if (inDeps && /\}/.test(raw)) inDeps = false;
        }
        const L = { raw, code: ctx.lines.code[i], nostr: ctx.lines.nostr[i], file: ctx.file.name, inDeps };
        for (const r of R) {
          if (!r.check || disabled.has(r.id) || !r.kinds.includes(ctx.kind)) continue;
          let res;
          try { res = r.check(L, ctx, i); } catch (e) { res = null; }
          if (!res) continue;
          (Array.isArray(res) ? res : [res]).forEach(x => add(ctx, r, i, x));
        }
      });
    }
    // regras de projeto
    const RID = id => R.find(r => r.id === id);
    const routes = ctxs.filter(c => c.kind === 'js').flatMap(routesOf);
    const all = ctxs.map(c => c.all).join('\n');
    if (!disabled.has('CG-AC-01')) for (const rt of routes) {
      if (rt.how || rt.isPublic) continue;
      const mut = /POST|PUT|PATCH|DELETE|ALL/.test(rt.method);
      const hi = SENS_HIGH.test(rt.path), s = SENS.test(rt.path);
      if (!hi && !s && !mut) continue;
      const ctx = ctxs.find(c => c.file.name === rt.file);
      add(ctx, RID('CG-AC-01'), rt.line, { sev: hi ? 'alta' : (s && mut ? 'alta' : 'media'), msg: `${rt.method} ${rt.path} sem middleware de autenticação` });
    }
    if (!disabled.has('CG-AUTH-04') && !/rate-?limit|rateLimit|RateLimiter|slowDown|express-brute|limiter|throttl/i.test(all)) {
      const lg = routes.find(r => /login|signin|sign-in|entrar|auth\/token|sessions?$/i.test(r.path) && r.method !== 'GET');
      if (lg) add(ctxs.find(c => c.file.name === lg.file), RID('CG-AUTH-04'), lg.line, { msg: `${lg.method} ${lg.path} sem limitação de tentativas` });
    }
    if (!disabled.has('CG-CFG-03') && !/helmet/.test(all)) {
      for (const ctx of ctxs) { const i = ctx.lines.code.findIndex(l => /\bexpress\s*\(\s*\)/.test(l)); if (i >= 0) { add(ctx, RID('CG-CFG-03'), i, { msg: 'App Express sem helmet' }); break; } }
    }
    if (!disabled.has('CG-VAL-01')) for (const ctx of ctxs) {
      if (ctx.kind !== 'js') continue;
      if (/\b(?:joi|Joi|zod|z\.object|yup|express-validator|celebrate|ajv|Ajv|class-validator|superstruct|valibot|checkSchema)\b/.test(ctx.all)) continue;
      const i = ctx.lines.code.findIndex(l => /\breq\.(?:body|query|params)\b/.test(l));
      if (i >= 0) add(ctx, RID('CG-VAL-01'), i, { msg: 'Nenhuma biblioteca de validação no arquivo' });
    }
    // deduplicação
    const seen = new Map(), res = [];
    for (const f of out) {
      const g = RID(f.rule).group;
      const k = f.file + ':' + f.line + ':' + (g || f.rule + f.msg);
      const prev = seen.get(k);
      if (prev) { if (SEV_RANK[f.sev] > SEV_RANK[prev.sev]) Object.assign(prev, f); continue; }
      seen.set(k, f); res.push(f);
    }
    res.sort((a, b) => SEV_RANK[b.sev] - SEV_RANK[a.sev] || a.file.localeCompare(b.file) || a.line - b.line);
    // inventário de rede
    const outbound = [];
    ctxs.forEach(ctx => ctx.lines.code.forEach((l, i) => {
      const re = /['"`]((?:https?|wss?|mongodb(?:\+srv)?|postgres(?:ql)?|mysql|redis|amqps?):\/\/[^'"`\s$]+)/gi;
      let m; while ((m = re.exec(ctx.kind === 'js' ? l : ctx.lines.raw[i]))) {
        if (/w3\.org|schemas?\./.test(m[1])) continue;
        const u = m[1].replace(/\/\/([^:/@]+):[^@/]+@/, '//$1:•••@');
        const proto = u.split(':')[0].toLowerCase();
        outbound.push({ file: ctx.file.name, line: i + 1, url: u, seguro: /^(https|wss|mongodb\+srv|amqps)$/.test(proto) || /localhost|127\.0\.0\.1/.test(u) });
      }
      const ls = /\.listen\s*\(\s*([^,)]+)(?:,\s*['"]([^'"]+)['"])?/.exec(l);
      if (ls && /express|http|app|server/i.test(ctx.all)) outbound.push({ file: ctx.file.name, line: i + 1, listen: ls[1].trim(), host: ls[2] || 'todas as interfaces (padrão)' });
    }));
    return { findings: res, routes: routes.map(r => Object.assign({}, r, { line: r.line + 1 })), net: outbound, files: ctxs.map(c => ({ name: c.file.name, kind: c.kind, lines: c.lines.raw.length, taint: [...c.taint] })) };
  }

  return { analyze, rules: R, OWASP, SEV_LABEL, SEV_RANK, mask, kindOf };
})();
export default CG;
