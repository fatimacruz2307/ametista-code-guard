import React from 'react';

export default function SuperficieExposta({ rotas, rede }) {
  return (
    <section className="band" style={{ background: 'var(--con2)', borderBlock: '1px solid var(--line)' }} id="superficie">
      <div className="wrap">
        <h2>Superfície exposta</h2>
        <p className="lead">Rotas HTTP declaradas no código e conexões de rede encontradas. Útil para conferir o que fica acessível de fora e o que trafega sem TLS.</p>
        <div className="two">
          <div className="scroll">
            <table className="stack">
              <thead><tr><th>Método</th><th>Rota</th><th>Local</th><th>Proteção</th></tr></thead>
              <tbody>
                {rotas.length ? rotas.map((r, i) => (
                  <tr key={i}>
                    <td data-l="Método"><span className="meth">{r.method}</span></td>
                    <td className="mono" data-l="Rota">{r.path}</td>
                    <td className="mono" data-l="Local">{r.file}:{r.line}</td>
                    <td data-l="Proteção">{r.how ? <span className="ok">{r.how}</span> : r.isPublic ? 'Pública' : <span className="s-alta" style={{ fontWeight: 600 }}>Nenhuma encontrada</span>}</td>
                  </tr>
                )) : <tr><td colSpan={4} style={{ color: 'var(--mut)' }}>Nenhuma rota Express encontrada nos arquivos.</td></tr>}
              </tbody>
            </table>
          </div>
          <div>
            <h3 style={{ fontSize: 17, marginBottom: 8 }}>Rede</h3>
            <ul className="netl">
              {rede.length ? rede.map((x, i) => (
                <li key={i}>
                  {x.listen
                    ? <>Servidor escuta na porta <code>{x.listen}</code>, em {x.host}</>
                    : <><span className={x.seguro ? 'ok' : 's-alta'} style={{ fontWeight: 600 }}>{x.seguro ? 'Com TLS' : 'Sem TLS'}</span> <code>{x.url}</code></>}
                  <br /><span className="mono" style={{ fontSize: 12.5, color: 'var(--mut)' }}>{x.file}:{x.line}</span>
                </li>
              )) : <li style={{ color: 'var(--mut)' }}>Nenhuma porta ou URL encontrada.</li>}
            </ul>
          </div>
        </div>
      </div>
    </section>
  );
}
