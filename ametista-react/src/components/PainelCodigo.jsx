import React, { useEffect, useRef, useState } from 'react';
import CG from '../engine/engine.js';
import SAMPLES from '../data/samples.js';
import { chaveDe } from '../App.jsx';

export default function PainelCodigo({ files, atual, modo, resultado, selecionado, foco, onExemplo, onColar, onModo, onAba, onRemover, onEditar, onLinha }) {
  const arquivo = files[atual];
  const info = resultado.files[atual];
  const codigoRef = useRef(null);
  const editorRef = useRef(null);
  const [exemplo, setExemplo] = useState('');

  // Rola até a linha do achado escolhido e pisca a linha.
  useEffect(() => {
    if (!foco || modo !== 'view') return;
    const box = codigoRef.current;
    const el = box && box.querySelector(`.ln[data-l="${foco.line}"]`);
    if (!el) return;
    box.scrollTop = el.offsetTop - box.clientHeight / 3;
    el.classList.remove('flash'); void el.offsetWidth; el.classList.add('flash');
  }, [foco, modo, atual]);

  useEffect(() => { if (modo === 'edit' && editorRef.current) editorRef.current.focus(); }, [modo, atual]);

  const marcas = {};
  if (arquivo) resultado.findings.filter(x => x.file === arquivo.name).forEach(x => {
    const h = marcas[x.line];
    if (!h || CG.SEV_RANK[x.sev] > CG.SEV_RANK[h]) marcas[x.line] = x.sev;
  });
  const sel = resultado.findings.find(f => chaveDe(f) === selecionado);

  const tab = e => {
    if (e.key !== 'Tab') return;
    e.preventDefault();
    const t = e.target, a = t.selectionStart;
    const novo = t.value.slice(0, a) + '  ' + t.value.slice(t.selectionEnd);
    onEditar(novo);
    requestAnimationFrame(() => { t.selectionStart = t.selectionEnd = a + 2; });
  };

  return (
    <section className="left" aria-label="Código">
      <div className="bar">
        <select className="btn" aria-label="Carregar exemplo" value={exemplo} onChange={e => { const v = e.target.value; setExemplo(v); if (v) onExemplo(v); }}>
          <option value="">Exemplos…</option>
          {Object.entries(SAMPLES).map(([k, s]) => <option key={k} value={k}>{s.nome}</option>)}
        </select>
        <button className="btn" type="button" onClick={onColar}>Colar código</button>
        <span className="sp" />
        <div className="seg" role="group" aria-label="Modo">
          <button className="btn" type="button" aria-pressed={modo === 'view'} onClick={() => onModo('view')}>Revisão</button>
          <button className="btn" type="button" aria-pressed={modo === 'edit'} onClick={() => onModo('edit')} disabled={!arquivo}>Editar</button>
        </div>
      </div>

      <div className="tabs" role="tablist">
        {files.map((f, i) => (
          <div key={f.name} className="tab" role="tab" tabIndex={0} aria-selected={i === atual}
            onClick={() => onAba(i)} onKeyDown={e => (e.key === 'Enter' || e.key === ' ') && (e.preventDefault(), onAba(i))}>
            {f.name}
            <span className="n">{resultado.findings.filter(x => x.file === f.name).length}</span>
            <button className="x" type="button" aria-label={`Remover ${f.name}`} onClick={e => { e.stopPropagation(); onRemover(i); }}>×</button>
          </div>
        ))}
      </div>

      <div className="codebox">
        {modo === 'edit' && arquivo ? (
          <textarea id="ed" ref={editorRef} spellCheck={false} aria-label="Editor de código"
            value={arquivo.content} onChange={e => onEditar(e.target.value)} onKeyDown={tab}
            placeholder="Cole aqui o código JavaScript" />
        ) : (
          <div className="code" ref={codigoRef}>
            {!arquivo ? (
              <div className="empty"><b>Nenhum arquivo.</b><br />Clique em Colar código para analisar um trecho, ou carregue um exemplo.</div>
            ) : arquivo.content.replace(/\r\n?/g, '\n').split('\n').map((l, i) => {
              const s = marcas[i + 1];
              const ehSel = sel && sel.file === arquivo.name && sel.line === i + 1;
              return (
                <div key={i} className={`ln${s ? ' hit' : ''}${ehSel ? ' sel' : ''}`} data-l={i + 1} onClick={s ? () => onLinha(i + 1) : undefined}>
                  <span className="g">{s && <i className={`s-${s}`} />}</span>
                  <span className="num">{i + 1}</span>
                  <pre>{l || ' '}</pre>
                </div>
              );
            })}
          </div>
        )}
      </div>

      <div className="foot">
        {arquivo && info
          ? `${info.lines} linhas · ${files.length} arquivo${files.length > 1 ? 's' : ''} no projeto` + (info.taint.length ? ` · entrada do usuário rastreada em: ${info.taint.join(', ')}` : '')
          : 'Nenhum arquivo carregado'}
      </div>
    </section>
  );
}
