import React, { useEffect, useRef } from 'react';
import CG from '../engine/engine.js';

export default function CartaoAchado({ achado, aberto, onAbrir }) {
  const r = CG.rules.find(x => x.id === achado.rule);
  const ref = useRef(null);
  useEffect(() => { if (aberto && ref.current) ref.current.scrollIntoView({ block: 'nearest' }); }, [aberto]);

  return (
    <div className={`it${aberto ? ' open' : ''}`} ref={ref}>
      <button type="button" aria-expanded={aberto} onClick={onAbrir}>
        <span className={`sev s-${achado.sev}`}>{CG.SEV_LABEL[achado.sev]}</span>
        <span className="t">{r.title}</span>
        <span className="m">{achado.msg}</span>
        <span className="loc">{achado.file}:{achado.line} · {achado.rule} · {r.owasp}</span>
      </button>
      <div className="det">
        <h4>Por que é um problema</h4><p>{r.desc}</p>
        <h4>Como corrigir</h4><p>{r.fix}</p>
        <h4>Antes</h4><pre className="bad">{r.bad}</pre>
        <h4>Depois</h4><pre className="good">{r.good}</pre>
        <div className="refs">
          <a href="https://owasp.org/Top10/2025/" target="_blank" rel="noopener noreferrer">{CG.OWASP[r.owasp]}</a>
          {r.cwe.map(c => <a key={c} href={`https://cwe.mitre.org/data/definitions/${c}.html`} target="_blank" rel="noopener noreferrer">CWE-{c}</a>)}
        </div>
      </div>
    </div>
  );
}
