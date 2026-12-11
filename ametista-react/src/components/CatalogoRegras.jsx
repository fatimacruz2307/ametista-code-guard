import React from 'react';
import CG from '../engine/engine.js';

export default function CatalogoRegras({ achados, desligadas, onAlternar, onLigarTodas, nomesAuth, onNomesAuth }) {
  const contagem = {};
  achados.forEach(f => { contagem[f.rule] = (contagem[f.rule] || 0) + 1; });
  return (
    <section className="band" id="regras">
      <div className="wrap">
        <h2>Catálogo de regras</h2>
        <p className="lead">Cada regra é um padrão textual com algumas checagens de contexto, como saber se um valor vem da requisição. Desligue as que não se aplicam ao seu projeto; a escolha fica salva neste navegador.</p>
        <div className="cfg">
          <label htmlFor="authx">Nomes extras de middleware de autenticação
            <input id="authx" placeholder="ex.: garantirSessao, checkPermission" autoComplete="off" value={nomesAuth} onChange={e => onNomesAuth(e.target.value)} />
          </label>
          <button className="btn" type="button" onClick={onLigarTodas}>Ligar todas</button>
        </div>
        <div className="scroll">
          <table className="rules stack">
            <thead><tr><th>Ativa</th><th>ID</th><th>Regra</th><th>Severidade</th><th>OWASP 2025</th><th>CWE</th></tr></thead>
            <tbody>
              {CG.rules.map(r => {
                const ligada = !desligadas.has(r.id);
                return (
                  <tr key={r.id} className={ligada ? '' : 'off'}>
                    <td data-l="Ativa"><input className="tg" type="checkbox" checked={ligada} aria-label={`Ativar ${r.id}`} onChange={e => onAlternar(r.id, e.target.checked)} /></td>
                    <td className="mono" data-l="ID">{r.id}</td>
                    <td data-l="Regra">{r.title}{contagem[r.id] ? <span style={{ color: 'var(--mut)', fontSize: 13 }}> ({contagem[r.id]})</span> : null}</td>
                    <td data-l="Severidade"><span className={`sev s-${r.sev}`}>{CG.SEV_LABEL[r.sev]}</span></td>
                    <td data-l="OWASP 2025">{r.owasp}</td>
                    <td className="mono" data-l="CWE">{r.cwe.join(', ')}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>
    </section>
  );
}
