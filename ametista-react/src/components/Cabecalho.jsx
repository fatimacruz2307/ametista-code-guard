import React from 'react';
import CG from '../engine/engine.js';
import { SEVS } from '../App.jsx';

export default function Cabecalho({ achados }) {
  return (
    <header className="band" style={{ paddingBottom: 0 }}>
      <div className="wrap top">
        <div>
          <h1>Ametista <span style={{ color: 'var(--pur)' }}>Code Guard</span></h1>
          <p>Revisão de código seguro para JavaScript. Cole o código: regras simples e explicáveis apontam padrões inseguros, a categoria de risco e uma correção inicial. Nada sai do seu navegador.</p>
        </div>
        <div className="tally" aria-live="polite">
          {SEVS.map(s => (
            <div key={s}>
              <b>{achados.filter(x => x.sev === s).length}</b>
              <span className={`sev s-${s}`}>{CG.SEV_LABEL[s]}</span>
            </div>
          ))}
        </div>
      </div>
    </header>
  );
}
