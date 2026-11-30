# 🔒 Audit-NsgOpenRules
 
Script PowerShell que audita os **Network Security Groups (NSGs)** do Azure e identifica regras que expõem portas sensíveis (SSH, RDP, SMB, bancos de dados) diretamente para a internet.
 
> ⚠️ O script é **somente leitura**. Ele não cria, altera nem remove nenhum recurso.
 
---
 
## 📋 O que ele faz
 
1. Conecta no Azure (pede login caso não exista sessão ativa)
2. Percorre as subscriptions informadas, ou todas as que você tem acesso
3. Lê todos os NSGs de cada subscription
4. Filtra regras de **entrada** com acesso **permitido** e origem **pública** (`*`, `Internet`, `Any`, `0.0.0.0/0`)
5. Verifica se essas regras cobrem portas sensíveis ou liberam **todas** as portas
6. Exibe uma tabela com os achados e, opcionalmente, exporta para CSV
## 🔄 Fluxo de execução
 
```mermaid
flowchart TD
    A[Início] --> B{Sessão Azure ativa?}
    B -- Não --> C[Connect-AzAccount]
    B -- Sim --> D[Lista subscriptions]
    C --> D
    D --> E[Para cada subscription: lê os NSGs]
    E --> F[Filtra regras Inbound + Allow]
    F --> G{Origem pública?}
    G -- Não --> H[Ignora a regra]
    G -- Sim --> I{Expõe porta sensível ou todas as portas?}
    I -- Não --> H
    I -- Sim --> J[Registra o achado]
    J --> K[Exibe tabela e exporta CSV opcional]
    H --> K
```
 
## ✅ Pré-requisitos
 
- PowerShell 5.1 ou superior (recomendado: PowerShell 7+)
- Módulo [Az](https://learn.microsoft.com/powershell/azure/install-azure-powershell)
- Permissão de leitura nas subscriptions (função **Reader** é suficiente)
```powershell
Install-Module Az -Scope CurrentUser
```
 
## 🚀 Como usar
 
Auditar todas as subscriptions acessíveis:
 
```powershell
.\Audit-NsgOpenRules.ps1
```
 
Auditar uma subscription específica e exportar o resultado:
 
```powershell
.\Audit-NsgOpenRules.ps1 -SubscriptionId "00000000-0000-0000-0000-000000000000" -CaminhoCsv ".\auditoria-nsg.csv"
```
 
Definir suas próprias portas sensíveis:
 
```powershell
.\Audit-NsgOpenRules.ps1 -PortasSensiveis 22, 3389, 8080
```
 
## ⚙️ Parâmetros
 
| Parâmetro | Tipo | Obrigatório | Descrição |
|---|---|---|---|
| `SubscriptionId` | `string[]` | Não | Subscriptions a auditar. Se omitido, audita todas as acessíveis. |
| `PortasSensiveis` | `int[]` | Não | Portas consideradas críticas. Padrão: `22, 3389, 445, 1433, 3306, 5432, 5985, 5986`. |
| `CaminhoCsv` | `string` | Não | Caminho do arquivo CSV para exportar o resultado. |
 
## 📊 Exemplo de saída
 
```text
Subscription  ResourceGroup  NSG          Regra       Prioridade  Origem    Portas  Severidade
------------  -------------  ---          -----       ----------  ------    ------  ----------
Producao      rg-web         nsg-web-01   Allow-RDP   200         *         3389    Alta
Dev           rg-lab         nsg-teste    Allow-Any   100         Internet  TODAS   Crítica
```
 
## 🚦 Níveis de severidade
 
| Severidade | Critério |
|---|---|
| **Crítica** | A regra libera **todas as portas** para a internet. |
| **Alta** | A regra libera **uma ou mais portas sensíveis** para a internet. |
 
## 🔌 Portas verificadas por padrão
 
| Porta | Serviço |
|---|---|
| 22 | SSH |
| 3389 | RDP |
| 445 | SMB |
| 1433 | SQL Server |
| 3306 | MySQL |
| 5432 | PostgreSQL |
| 5985 / 5986 | WinRM (HTTP / HTTPS) |
 
## ⚠️ Limitações
 
Este script é um ponto de partida para auditoria, não substitui ferramentas como Microsoft Defender for Cloud ou Azure Policy. Pontos de atenção:
 
- Considera apenas as regras **personalizadas** do NSG, não as regras padrão do Azure.
- Não avalia a **ordem de prioridade**: se uma regra `Deny` de prioridade menor (número menor) bloquear o tráfego antes, o achado pode ser um falso positivo.
- Não verifica se o NSG está **associado** a uma subnet ou NIC.
- Considera como origem pública apenas `*`, `Internet`, `Any`, `0.0.0.0/0` e `::/0`. Outros service tags e Application Security Groups não são avaliados.
## 💡 Ideias de evolução
 
- [ ] Considerar a prioridade das regras e regras `Deny`
- [ ] Informar se o NSG está associado a subnet ou NIC
- [ ] Exportar relatório em HTML
- [ ] Rodar de forma agendada com Azure Automation ou GitHub Actions
- [ ] Enviar o resultado por e-mail ou Teams
## 📁 Estrutura sugerida no repositório
 
```text
azure-automation/
├── README.md
└── powershell/
    └── Audit-NsgOpenRules.ps1
```
 
## 🧪 Testando com segurança
 
Em uma conta de estudo, crie um NSG de teste com uma regra liberando a porta 3389 para `*`, rode o script e confirme que o achado aparece. Depois, apague o NSG de teste.
 
## 📄 Licença
 
Distribuído sob a licença MIT. Sinta-se à vontade para usar e adaptar.
 
## 👤 Autor
 
Feito por **Seu Nome** · [LinkedIn](https://linkedin.com/in/seu-usuario) · [GitHub](https://github.com/seu-usuario)
 
