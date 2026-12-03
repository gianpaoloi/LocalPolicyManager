# LocalPolicyManager

Mock locale del servizio reale **One Platform Authorizer**, di cui riproduce le API: [Swagger UI](https://oneplatform-authorizer.agyo.io/swagger-ui/index.html) (spec: `https://oneplatform-authorizer-test.agyo.io/v3/api-docs`).
Le decisioni non sono simulate: sono prese dalle **policy Rego** reali, valutate da [OPA](https://www.openpolicyagent.org/) avviato come processo figlio.

## Requisiti

- .NET SDK (progetto `net11.0`)
- `tools\opa.exe` (OPA per Windows). Se manca:
  ```powershell
  curl.exe -L --ssl-no-revoke -o tools\opa.exe https://github.com/open-policy-agent/opa/releases/latest/download/opa_windows_amd64.exe
  ```
- Il repository `rego-policies` (per le policy di piattaforma `main\platform`)

## Avvio

```powershell
cd C:\Repos\POC\LocalPolicyManager
dotnet run
```

Il server ascolta su `http://localhost:8080` (cambiabile con `Urls`). All'avvio:
1. cerca i `.rego` nelle cartelle `Rego:PolicyRoots` (esclusi i `*_test.rego`);
2. per ogni `package` trovato genera il wrapper "system" dal template `main\platform\private\templates\system-policy.rego.tpl` (come la pipeline di rego-policies; definisce `_is_granted`, `_responses_map`, ecc.);
3. avvia `opa run --server` su una porta libera con policy, piattaforma e wrapper.

**Le policy vengono lette solo all'avvio: dopo ogni modifica a un `.rego` riavvia il server.**
Premi Ctrl+C per chiudere (OPA viene terminato con il server; se uccidi il processo a forza, chiudi a mano l'`opa.exe` rimasto).

## Configurazione (`appsettings.json`)

| Chiave | Significato |
|---|---|
| `Rego:PolicyRoots` | Cartelle con le policy da caricare (anche più di una). Oggi: `C:\Repos\AlyCE\docs\rego\rego-policies\main`. Per aggiungere policy basta metterle lì (o aggiungere una root) e riavviare. |
| `Rego:PlatformPath` | Policy di piattaforma (`main\platform` di rego-policies) |
| `Rego:OpaPath` | Percorso di `opa.exe` |
| `Rego:Env` | Valore della variabile `ENV` per OPA (`dev`/`test`/`prod`) |

Si può sovrascrivere da riga di comando/variabili, es. `$env:Rego__PolicyRoots__0 = 'C:\altra\cartella'`.

## Policy assegnate (`Assignments`)

Simulano le policy assegnate dal Policy Manager (`explicitly_added` / `_is_granted`). Per ogni utente (subject id, GUID = `identity.id` della richiesta) si indicano le policy assegnate:

```json
"Assignments": {
  "Users": {
    "<userGuid>": {
      "Policies": [ "tse:finance_light:v1:registrazioni_primanota" ],
      "Workspaces": {
        "<workspaceGuid>": {
          "Policies": [ "tse:finance_light:v1:registrazioni_primanota" ],
          "IsAdmin": false,
          "IsOwner": false
        }
      }
    }
  }
}
```

- `Policies` (utente): assegnate all'utente a livello globale (valgono per qualsiasi workspace/risorsa).
- `Workspaces`: assegnazioni dell'utente su quel workspace (GUID = `tenancy.id` della risorsa):
  - `Policies`: policy assegnate solo su quel workspace;
  - `IsOwner`: l'utente è owner dell'azienda (aggiunge `core.legacy.v1.owner`; `is_tenancy_owner` e, per la gerarchia dei ruoli, anche admin);
  - `IsAdmin`: l'utente è admin dell'azienda (aggiunge `core.legacy.v1.admin`; `is_tenancy_admin`).
  - I flag valgono per le policy che usano `is_owner_of_tenancy_of_resource` / `is_admin_of_tenancy_of_resource` (es. la prima nota).
- Si possono indicare anche ruoli legacy (es. `core.legacy.v1.admin`); i `:` sono convertiti in `.`.
- Le assegnazioni vengono **aggiunte** a `identity.profile` eventualmente passato nella richiesta, che quindi non è più necessario per questo caso.
- Modifiche a `appsettings.json`: riavvia il server.

## Pagina delle chiamate

Aprendo `http://localhost:8080/` si vede l'elenco di tutte le chiamate `/api/*` ricevute (le più recenti in alto): ora, endpoint, azione, utente, esito per risorsa (ALLOW/DENY, errori in rosso), status HTTP e durata. Cliccando una riga si vedono request e response complete in JSON.

- Si aggiorna da sola ogni 2 secondi (si può disattivare); **Svuota** cancella la cronologia.
- Lo storico è in memoria (ultime 500 chiamate) e si perde al riavvio.
- I dati sono esposti anche come JSON: `GET /_calls?after=<id>` e `DELETE /_calls`.

## Mapping azione → policy

`action` = `<dominio>:<sottodominio>:<versione>:<regola>` → package Rego con i `:` sostituiti da `.`.

- Policy booleane: `tse:finance_light:v1:registrazioni_primanota` → `package tse.finance_light.v1.registrazioni_primanota`
- Filtri (`/filters`): usano la policy *fragment* `package fragments.<stesso nome>`

Azione senza policy corrispondente → `404 POLICY_NOT_FOUND` (nel bulk: errore sulla singola richiesta, `POLICY_EVALUATION_ERROR`).

## Input

Per ogni risorsa viene valutata la policy con l'input standard dell'Authorizer:

```json
{ "identity": { "id": "...", "profile": { ... } }, "resource": { "id": "...", "tenancy": { ... }, "attributes": { ... } } }
```

`identity.profile` **non viene ricavato dal server**: va passato nella richiesta (permessi per scope/workspace), come nei test delle policy.

## Endpoint

Tutti `POST`, `Content-Type: application/json`.

| Endpoint | Note |
|---|---|
| `/api/v1/authorized` | `{ "<resourceId>": { "result": bool, "violations": [..] } }` |
| `/api/v2/authorized` | `responses` per risorsa con `result`, `allows`, `denies`, `decisionId`; query `metrics=true` |
| `/api/v2/bulk/authorized` | `requests` = mappa `chiave → AuthorizationRequest`; per ogni chiave `status` OK/ERROR |
| `/api/v1/filters`, `/api/v2/filters` | condizioni UCAST ottenute con partial evaluation della policy fragment |

`authorizationDetails` e gli header (`X-App-Name`, ...) sono ignorati. Gli errori di validazione danno `400` con `ApiError`.

### Esempio

Policy `tse:finance_light:v1:registrazioni_primanota` (autorizza se policy assegnata, owner o admin del workspace):

```powershell
$body = @{
  identity = @{ id = 'user@example.com'; profile = @{ scopes = @{ workspaceId = @{
      type = 'WORKSPACE'; permissions = @(@{ name = 'core.legacy.v1.admin' }) } } } }
  action = 'tse:finance_light:v1:registrazioni_primanota'
  resources = @(@{ id = 'r1'; tenancy = @{ id = 'workspaceId'; type = 'WORKSPACE' } })
} | ConvertTo-Json -Depth 10

Invoke-RestMethod -Method Post http://localhost:8080/api/v2/authorized -ContentType application/json -Body $body
```

Risposta: `result: true` con `allows.is_tenancy_admin`. Con `core.legacy.v1.write`, o admin di un altro workspace, `result: false`.

## Limiti noti

- Il caso `_is_granted` (policy assegnata esplicitamente) è valutato dal wrapper sul profilo passato nella richiesta.
- Il dato workspace di PIP non è disponibile (`GET_WORKSPACE_DATA_FROM_PIP=false`); si può passare `context.workspaceData` come farebbe l'Authorizer.
- **Filtri**: la conversione in UCAST della partial evaluation è best effort e supporta solo espressioni semplici (`eq/ne/lt/lte/gt/gte/in/contains/startswith/endswith` su `input.*`). Provata su un fragment reale (`accounting_precog`), OPA restituisce residui con comprehension/`support` che il convertitore **non gestisce** (errore 500). La bozza attuale non ha fragment, quindi `/filters` per quell'azione risponde 404.
- Nessuna autenticazione e nessun 401/403/429.
