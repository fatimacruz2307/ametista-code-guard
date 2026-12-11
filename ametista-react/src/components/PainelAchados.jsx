import React, { useState } from 'react';
import CG from '../engine/engine.js';
import { SEVS, chaveDe } from '../App.jsx';
import CartaoAchado from './CartaoAchado.jsx';
import { relatorioMarkdown, relatorioJson, copiar } from '../utils/relatorio.js';

const AREAS = [...new Set(CG.rules.map(r => r.area))];

export default function PainelAchados({ files, resultado, selecionado, sevAtivas, onSev, area, onArea, onAbrir }) {
  const [aviso, setAviso] = useState('');
  const todos = resultado.findings;
  const visiveis = todos.filter(f => sevAtivas.has(f.sev) && (!area || CG.rules.find(r => r.id === f.rule).area === area));

  const alternarSev = s => {
    const n = new Set(sevAtivas);
    n.has(s) ? n.delete(s) : n.add(s);
    onSev(n);
  };
  const copiarComo = async (tipo) => {
    const texto = tipo === 'md' ? relatorioMarkdown(files, visiveis) : relatorioJson(files, visiveis, resultado.routes);
    const ok = await copiar(texto);
    setAviso(ok ? `${tipo === 'md' ? 'Relatório em Markdown' : 'JSON'} copiado.` : 'Não foi possível copiar neste navegador.');
    setTimeout(() => setAviso(''), 3000);
  };

  let corpo;
  if (!files.length) corpo = <div className="none"><b>Aguardando código</b>Os achados aparecem aqui assim que houver código colado.</div>;
  else if (!todos.length) corpo = <div className="none"><b>Nenhum padrão inseguro encontrado</b>As regras ativas não acharam problemas. Isso não garante que o código é seguro; revise a lógica de negócio e as permissões.</div>;
  else if (!visiveis.length) corpo = <div className="none"><b>Nada com esses filtros</b>Ajuste a severidade ou a área.</div>;
  else corpo = visiveis.map(f => <CartaoAchado key={chaveDe(f)} achado={f} aberto={selecionado === chaveDe(f)} onAbrir={() => onAbrir(f)} />);

  return (
    <section className="right" aria-label="Achados">
      <div className="fhead">
        <div className="row">
          {SEVS.map(s => (
            <button key={s} className="chip" type="button" aria-pressed={sevAtivas.has(s)} onClick={() => alternarSev(s)}>
              <span className={`sev s-${s}`}>{CG.SEV_LABEL[s]} {todos.filter(x => x.sev === s).length}</span>
            </button>
          ))}
        </div>
        <div className="row">
          <select className="btn" aria-label="Filtrar por área" value={area} onChange={e => onArea(e.target.value)}>
            <option value="">Todas as áreas</option>
            {AREAS.map(a => <option key={a}>{a}</option>)}
          </select>
        </div>
        <div className="row">
          <button className="btn" type="button" onClick={() => copiarComo('md')}>Copiar relatório</button>
          <button className="btn" type="button" onClick={() => copiarComo('json')}>Copiar JSON</button>
          <span style={{ fontSize: 14, color: 'var(--mut)' }} aria-live="polite">{aviso}</span>
        </div>
      </div>
      <div className="list">{corpo}</div>
    </section>
  );
}
