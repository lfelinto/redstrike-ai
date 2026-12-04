# Resumo de Contexto & Comparativo — Redstrike (Claude Code) × Strix

**Para:** Rodrigo · **Data:** 03/12/2026
**Assunto:** Potencial da abordagem Redstrike (orquestração Claude Code + skills) na operação de pentest/IR, com comparativo de execução contra o Strix no mesmo alvo.

---

## 1. O que foi entregue desde 27/11 (números reais)

Três engagements rodados de ponta a ponta, dois ativos (CSF, lab) e um de resposta a incidente (Pine).

| Engagement | Tipo | Categorias avaliadas | Findings *aceitos* | Artefatos | Evidência |
|---|---|---|---|---|---|
| **Banco CSF** (Carrefour Soluções Financeiras) | Pentest ativo (incidente) | 69 (14 attempted, 9 blocked, 22 skipped, 21 n/a) | **3** (de 11 brutos) | 176 JSON/MD | **5,7 MB** |
| **Banco Pine** (SDP #82255) | IR + CTI (passivo→ativo) | 69 (45 blocked = passive-only, por desenho) | n/a (produto = inteligência) | 20 docs CTI/OSINT + `scan-c2` (43 arquivos) | **840 KB** |
| **Lab bancocn** | Pentest ativo (referência) | 69 (4 attempted, 41 skipped) | **2** (de 2) | 46 JSON/MD | 2,3 MB |

### Findings confirmados (CSF + Lab)
- 🟠 **MEDIUM** — `Apigee API Gateway Misconfiguration`: Unbound Variable Disclosure em `/aquisicao` e `/consignado` (Banco CSF).
- 🟡 LOW — Cadeia TLS incompleta em `uatfatura.cartaosamsclub.com.br`.
- 🟡 LOW — Cifras Non-PFS/CBC aceitas em `uatfatura.cartaosamsclub.com.br`.
- 🟡 LOW — PHP 5.6.40 EOL exposto via `X-Powered-By` (lab).
- 🟡 LOW — Admin panel com PHP source disclosure (lab).

### Entregável Pine (o "produto bonito")
`cti/RELATORIO_CONSOLIDADO_CTI.html` — **58 KB, 13 seções**: executivo, partes, cronologia, atribuição, MITRE ATT&CK, gaps de contenção, OSINT, recomendações, inventário ativo do C2, deliverables, limites. Fonte `.md` com **1.856 linhas / 15.340 palavras**.

**Destaques de inteligência no Pine:**
- **Atribuição à campanha BREEZE COMET (UNC5669)**, confiança média-alta.
- **Inventário ativo do C2** `84.32.64.72`: 49 portas TCP, 41 arquivos baixados (via `scan-c2`).
- **CA SSH do operador comprometida** (porta 47091): certificados forjados para principals `__administrator`, `admin`, `sup_devops`; principal `Vault-root-<hash>` liga ao Vault do Pine.
- **Painel de campanha** (porta 8090): path-traversal write+read confirmado contra diretórios **Autbank** (HSM, Tomcat9, Certificados, Segurança).
- **Prova de alcance ao Banco Central (RSFN/SPI)** com o certificado P110 → risco de fraude PIX em nome do banco.

---

## 2. A abordagem Redstrike (por que entrega mais)

O Redstrike **não é um scanner** — é um **orquestrador** sobre o Claude Code com ~130 skills especializadas e **revisores independentes por classe**:

1. **Recon → ledgers de cobertura e superfície** (não só "rodou", mas "testou X de Y superfícies").
2. **Cada classe de vuln** tem seu *context feeder* → *executor* → **`<classe>-verify` (reviewer independente)**. Só achado aprovado pelo revisor vai ao relatório.
3. **Recall-audit + exhaustion-adversary**: um agente dedicado tenta *refutar* o "trabalho completo" e aponta gaps.
4. **Cadeias de ataque**: compõe achados aceitos em kill-chains.
5. **Relatório final** consolidado, com CVSS normalizado e evidência.

**Human-in-the-loop nos pontos certos:** gates de aprovação só nas fases de *exploitation/post-exploitation* — detecção e PoC benigno rodam autônomos.

---

## 3. Comparativo com Strix (mesmo alvo: Banco Pine)

| Dimensão | **Redstrike (Claude Code)** | **Strix 1.7.0** |
|---|---|---|
| Modelo | Claude Opus/Sonnet (orquestrador + revisores) | deepseek-v4-flash (5 agentes recon) |
| Modo | IR/CTI adaptativo + pentest | `deep`, multi-target (6 hosts) |
| Saída | Relatório consolidado 58 KB, 13 seções, atribuição | SARIF + findings |
| Revisão por achado | Sim (`*-verify` independente) | Não (single-pass por agente) |
| Custo no alvo (Pine) | ~US$ **11** | **US$ 1,59** (1.745 requests) |
| Duplicados/ruído | Baixo (revisão descarta) | Alto: **150 itens brutos → 3 consolidados** |
| Atribuição a grupo | Sim (BREEZE COMET/UNC5669, com base) | Recon por-host |
| Uso de evidência externa (scan-c2, chaves SSH) | Sim — integrou 43 arquivos do scan ativo | Não ingere evidência externa por padrão |

### Resultado final do Strix no Pine (run concluído)

O Strix rodou **`deep`, 6 hosts, 1.745 requests, US$ 1,59** e produziu **150 itens brutos**, dos quais
**3 findings reais** consolidados (o resto foi descartado como "requires further review"):

| Sev | Achado | Alvo |
|---|---|---|
| 🟠 **HIGH** | OAuth `redirect_uri` bypass (CWE-601) | `sso.pine.com` — cliente Keycloak `parcerias-interno` |
| 🟡 MEDIUM | CORS origin reflection com credenciais (CWE-942) | `gateway.pine.com/Varejo/ConsignadoPublico/BFF/TokenAmigoz` |
| 🟡 LOW | Trust em `X-Forwarded-Host` no `Set-Cookie` (CWE-346) | `gateway.pine.com` (mesmo endpoint) |

**Leitura:** o Strix é **muito barato e rápido** (US$ 1,59 por um `deep` de 6 hosts) e é **bom em
superfície web ampla** — os 3 achados estão em `*.pine.com` / `sso.pine.com` / `gateway.pine.com`,
superfície que o Redstrike **não cobriu** (o Redstrike focou `bancopine.com.br` e o incidente no C2).
Em troca, o Redstrike entregou o **produto CTI/IR** (atribuição, MITRE, inventário de 49 portas do C2,
autbank/HSM, risco fraude PIX/BCB) que o Strix **não produz**. Custo do Redstrike é ~7× maior e mais
lento, mas com **revisão por achado** e ledgers de cobertura provada; o Strix dá **volume bruto** com
**ruído alto** (150→3). São **complementares**: Strix = triage barato e amplo de superfície web;
Redstrike = aprofundamento verificado + inteligência de incidente.

> **Validação cruzada concluída:** o Redstrike reexecutou os 3 achados do Strix de forma independente
> (`validation-strix/`) e **confirmou 3/3** (OAuth, CORS e host-header). O padrão de ouro apareceu: o
> Strix *achou* numa superfície que o Redstrike não olhava (`pine.com`, e categorias web travadas por
> `passive_only`) — e o Redstrike *confirmou* com disciplina de verificador.

---

## 4. Recomendação

- **Adotar Redstrike** para engagements que exigem **produto final auditável** (cliente financeiro, incidente ativo): cobertura provada, revisão independente, relatório pronto.
- **Usar Strix** como **primeira passada barata** em volume (triage), alimentando o Redstrike com superfície e pistas.
- **Diferencial defensável:** o Redstrike provou que consegue **operar IR/CTI**, não só pentest — integrou evidência ativa (scan do C2), fez atribuição a grupo e mapeou MITRE — algo que ferramentas de scan não fazem.

---

*Documento de uso interno. Números extraídos diretamente dos ledgers e relatórios em `engagements/`.*
