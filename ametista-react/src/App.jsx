import React, { useDeferredValue, useMemo, useState } from 'react';
import CG from './engine/engine.js';
import SAMPLES from './data/samples.js';
import { ler, gravar } from './utils/storage.js';
import Cabecalho from './components/Cabecalho.jsx';
import PainelCodigo from './components/PainelCodigo.jsx';
import PainelAchados from './components/PainelAchados.jsx';
import SuperficieExposta from './components/SuperficieExposta.jsx';
import CatalogoRegras from './components/CatalogoRegras.jsx';
import ComoFunciona from './components/ComoFunciona.jsx';

export const SEVS = ['critica', 'alta', 'media', 'baixa'];
export const chaveDe = f => `${f.file}:${f.line}:${f.rule}:${f.msg}`;

const copiaArquivos = files => files.map(f => ({ ...f }));

export default function App() {
  const [files, setFiles] = useState(() => copiaArquivos(SAMPLES.api.files));
  const [atual, setAtual] = useState(0);
  const [modo, setModo] = useState('view');
  const [selecionado, setSelecionado] = useState(null);
  const [foco, setFoco] = useState(null);
  const [sevAtivas, setSevAtivas] = useState(() => new Set(SEVS));
  const [area, setArea] = useState('');
  const [desligadas, setDesligadas] = useState(() => new Set(ler('disabled', [])));
  const [nomesAuth, setNomesAuth] = useState(() => ler('authx', ''));

  // A análise segue o texto com um pequeno atraso, para a digitação não travar.
  const filesAnalise = useDeferredValue(files);
  const resultado = useMemo(() => CG.analyze(filesAnalise, {
    disabled: [...desligadas],
    authNames: nomesAuth.split(/[\s,;]+/).filter(Boolean)
  }), [filesAnalise, desligadas, nomesAuth]);

  // Na primeira abertura, o achado mais grave já vem aberto.
  const [abriuPrimeiro, setAbriuPrimeiro] = useState(false);
  if (!abriuPrimeiro && resultado.findings[0]) {
    setAbriuPrimeiro(true);
    setSelecionado(chaveDe(resultado.findings[0]));
    setFoco({ file: resultado.findings[0].file, line: resultado.findings[0].line, n: 0 });
  }

  const carregarExemplo = k => {
    setFiles(copiaArquivos(SAMPLES[k].files));
    setAtual(0); setSelecionado(null); setModo('view');
  };
  const colar = () => {
    let n = 1;
    while (files.some(f => f.name === `trecho-${n}.js`)) n++;
    setFiles([...files, { name: `trecho-${n}.js`, content: '' }]);
    setAtual(files.length); setModo('edit');
  };
  const remover = i => {
    const novos = files.filter((_, j) => j !== i);
    setFiles(novos);
    setAtual(Math.max(0, Math.min(atual, novos.length - 1)));
    if (!novos.length) setModo('view');
  };
  const editar = texto => setFiles(files.map((f, i) => (i === atual ? { ...f, content: texto } : f)));

  const abrirAchado = f => {
    const k = chaveDe(f);
    if (selecionado === k) { setSelecionado(null); return; }
    setSelecionado(k);
    setModo('view');
    setAtual(Math.max(0, files.findIndex(x => x.name === f.file)));
    setFoco({ file: f.file, line: f.line, n: Date.now() });
  };
  const clicarLinha = linha => {
    const f = resultado.findings
      .filter(x => x.file === files[atual].name && x.line === linha)
      .sort((a, b) => CG.SEV_RANK[b.sev] - CG.SEV_RANK[a.sev])[0];
    if (!f) return;
    setSevAtivas(s => new Set(s).add(f.sev)); setArea('');
    setSelecionado(chaveDe(f));
    setFoco({ file: f.file, line: f.line, n: Date.now() });
  };

  const alternarRegra = (id, ligada) => {
    const d = new Set(desligadas);
    ligada ? d.delete(id) : d.add(id);
    setDesligadas(d); gravar('disabled', [...d]);
  };
  const ligarTodas = () => { setDesligadas(new Set()); gravar('disabled', []); };
  const mudarNomesAuth = v => { setNomesAuth(v); gravar('authx', v); };

  return (
    <>
      <Cabecalho achados={resultado.findings} />
      <main className="band" style={{ paddingTop: 18 }}>
        <div className="wrap">
          <div className="bench">
            <PainelCodigo
              files={files} atual={atual} modo={modo} resultado={resultado} selecionado={selecionado} foco={foco}
              onExemplo={carregarExemplo} onColar={colar} onModo={setModo} onAba={setAtual} onRemover={remover}
              onEditar={editar} onLinha={clicarLinha}
            />
            <PainelAchados
              files={files} resultado={resultado} selecionado={selecionado}
              sevAtivas={sevAtivas} onSev={setSevAtivas} area={area} onArea={setArea} onAbrir={abrirAchado}
            />
          </div>
          <p style={{ fontSize: 13, color: 'var(--mut)', margin: '10px 0 0' }}>Os exemplos são códigos fictícios com falhas intencionais. Segredos aparecem mascarados no relatório copiado.</p>
        </div>
      </main>
      <SuperficieExposta rotas={resultado.routes} rede={resultado.net} />
      <CatalogoRegras
        achados={resultado.findings} desligadas={desligadas} onAlternar={alternarRegra} onLigarTodas={ligarTodas}
        nomesAuth={nomesAuth} onNomesAuth={mudarNomesAuth}
      />
      <ComoFunciona />
    </>
  );
}
