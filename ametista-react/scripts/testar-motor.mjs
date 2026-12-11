// Roda o motor de regras em todos os exemplos e confere os totais esperados.
import CG from '../src/engine/engine.js';
import SAMPLES from '../src/data/samples.js';

const esperado = { api: 25, front: 11, portalReact: 12, portalBackend: 16, portalSafe: 0, safe: 0 };
let falhou = false;
for (const [k, s] of Object.entries(SAMPLES)) {
  const n = CG.analyze(s.files).findings.length;
  const ok = n === esperado[k];
  if (!ok) falhou = true;
  console.log(`${ok ? 'ok ' : 'ERRO'} ${s.nome}: ${n} achados (esperado ${esperado[k]})`);
}
process.exit(falhou ? 1 : 0);
