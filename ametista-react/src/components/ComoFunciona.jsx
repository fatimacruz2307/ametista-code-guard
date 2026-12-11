import React from 'react';

const ETAPAS = [
  ['Leitura', 'Cada trecho colado vira uma aba e é analisado como JavaScript no navegador; os exemplos incluem também templates, package.json e .env.'],
  ['Preparação', 'Comentários são removidos sem mudar a numeração das linhas, e variáveis que recebem req.body, req.query, location etc. são marcadas como entrada do usuário.'],
  ['Regras', 'Regras de linha procuram padrões; regras de projeto olham o conjunto: rotas sem autenticação, ausência de helmet, de limitador e de validação.'],
  ['Achados', 'Cada achado recebe severidade, categoria OWASP, CWE, explicação e exemplo de correção. Repetidos na mesma linha são unidos.']
];

export default function ComoFunciona() {
  return (
    <section className="band" style={{ background: 'var(--con2)', borderTop: '1px solid var(--line)' }} id="como">
      <div className="wrap">
        <h2>Como a análise funciona</h2>
        <div className="flow">
          {ETAPAS.map(([t, d], i) => (
            <div key={t}><b>Etapa {i + 1}</b><h3>{t}</h3><p>{d}</p></div>
          ))}
        </div>
      </div>
    </section>
  );
}
