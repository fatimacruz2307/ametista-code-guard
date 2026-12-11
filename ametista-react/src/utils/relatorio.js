import CG from '../engine/engine.js';

const SEVS = ['critica', 'alta', 'media', 'baixa'];
const regra = id => CG.rules.find(r => r.id === id);
const ocultar = (f, s) => (f.secret ? s.split(f.secret).join(CG.mask(f.secret)) : s);

export function relatorioMarkdown(files, achados) {
  const d = new Date(), p = n => String(n).padStart(2, '0');
  const data = `${p(d.getDate())}/${p(d.getMonth() + 1)}/${d.getFullYear()} ${p(d.getHours())}:${p(d.getMinutes())}`;
  let md = `# Relatório Ametista Code Guard\n\nGerado em ${data} · ${files.length} arquivo(s): ${files.map(x => x.name).join(', ')}\n\n| Severidade | Achados |\n|---|---|\n`
    + SEVS.map(s => `| ${CG.SEV_LABEL[s]} | ${achados.filter(x => x.sev === s).length} |`).join('\n') + '\n';
  achados.forEach((x, i) => {
    const r = regra(x.rule);
    md += `\n## ${i + 1}. [${CG.SEV_LABEL[x.sev]}] ${r.title}\n\n- Local: \`${x.file}:${x.line}\`\n- Regra: ${x.rule} · ${CG.OWASP[r.owasp]} · ${r.cwe.map(c => 'CWE-' + c).join(', ')}\n- Achado: ${ocultar(x, x.msg)}\n\n\`\`\`js\n${ocultar(x, x.code)}\n\`\`\`\n\n**Por que importa:** ${r.desc}\n\n**Como corrigir:** ${r.fix}\n`;
  });
  return md;
}

export function relatorioJson(files, achados, rotas) {
  return JSON.stringify({
    gerado: new Date().toString(),
    arquivos: files.map(x => x.name),
    achados: achados.map(x => {
      const r = regra(x.rule);
      return { regra: x.rule, titulo: r.title, severidade: x.sev, owasp: CG.OWASP[r.owasp], cwe: r.cwe.map(c => 'CWE-' + c), arquivo: x.file, linha: x.line, mensagem: ocultar(x, x.msg), trecho: ocultar(x, x.code), correcao: r.fix };
    }),
    rotas: rotas.map(r => ({ metodo: r.method, rota: r.path, arquivo: r.file, linha: r.line, protecao: r.how || (r.isPublic ? 'pública' : null) }))
  }, null, 2);
}

export async function copiar(texto) {
  try { await navigator.clipboard.writeText(texto); return true; } catch {
    const t = document.createElement('textarea');
    t.value = texto; t.style.cssText = 'position:fixed;opacity:0';
    document.body.appendChild(t); t.select();
    let ok = false; try { ok = document.execCommand('copy'); } catch { ok = false; }
    t.remove(); return ok;
  }
}
