# Ametista Code Guard

Ferramenta de apoio à revisão de código seguro para JavaScript e Node.js, feita em React com Vite. O usuário cola o código e a ferramenta aponta padrões inseguros com linha, severidade, categoria do OWASP Top 10:2025, CWE, explicação e exemplo de correção. Toda a análise roda no navegador.

## Como rodar

Requer Node.js 18 ou mais recente.

```bash
cd ametista-code-guard
cd ametista-react

npm install
npm run dev          # abre em http://localhost:5173
```

Outros comandos:

```bash
npm run build        # gera a versão de produção em dist/
npm run build:single # gera um único index.html com tudo embutido, em dist-single/
npm run preview      # serve a pasta dist/ para conferência
npm run test:engine  # roda o motor nos três exemplos e confere os totais
```

## Estrutura

```
src/
  main.jsx                 ponto de entrada do React
  App.jsx                  estado da aplicação e análise (useMemo sobre o motor)
  styles.css               tema preto e roxo
  engine/engine.js         motor de regras (JavaScript puro, sem dependências)
  data/samples.js          três exemplos de um sistema acadêmico
  utils/relatorio.js       relatório em Markdown e JSON, cópia para a área de transferência
  utils/storage.js         preferências salvas no navegador
  components/
    Cabecalho.jsx          título e contagem por severidade
    PainelCodigo.jsx       exemplos, colar código, abas, código anotado e editor
    PainelAchados.jsx      filtros, exportação e lista de achados
    CartaoAchado.jsx       detalhe de um achado: por que importa, correção, antes/depois
    SuperficieExposta.jsx  rotas HTTP e conexões de rede encontradas
    CatalogoRegras.jsx     liga/desliga regras e nomes extras de middleware
    ComoFunciona.jsx       etapas da análise
scripts/testar-motor.mjs   teste do motor com os exemplos
```

## Como o motor funciona

1. **Leitura:** cada trecho colado vira uma aba e é analisado como JavaScript.
2. **Preparação:** comentários são removidos sem mudar a numeração das linhas, e variáveis que recebem `req.body`, `req.query`, `req.params`, `location` etc. são marcadas como entrada do usuário.
3. **Regras:** 35 regras por linha e 4 regras de projeto (rotas sem autenticação, ausência de helmet, de limitador de login e de validação).
4. **Consolidação:** supressão por comentário `// codeguard-ignore`, união de repetidos e ordenação por severidade.

Cada regra em `src/engine/engine.js` é um objeto com `id`, `title`, `sev`, `owasp`, `cwe`, `desc`, `fix`, `bad`, `good` e uma função `check`. Para criar uma regra nova, copie uma existente, ajuste o padrão e rode `npm run test:engine`.

## Limitações

O motor usa padrões textuais, sem árvore sintática, e não segue dados entre funções ou arquivos. Pode haver falsos positivos e falsos negativos; trate os achados como pontos de revisão.
