# DominoSentinel

Audit statico del codice (LotusScript e formula) di un'applicazione
Domino -- script library, agent, form, view (incluse le action/pulsanti
annidati al loro interno), le shared action e i default hardcoded sui campi
dei form -- piu' un inventario di chi puo' eseguire gli agent dal menu
Actions del client. Individua pattern a rischio (credenziali hardcoded,
injection, log di dati personali, gestione errori fragile) su una
tecnologia legacy per cui non esistono strumenti di analisi statica
moderni. Analogo, per Domino, a quello che
[`GemSentinel`](../portfolio-gemsentinel) fa per le dipendenze Ruby -- ma qui
non esiste un equivalente di NVD/OSV.dev per LotusScript, quindi il
controllo e' analisi statica di pattern, non scansione CVE.

Tra gli usi possibili, i pattern individuati sono utili anche come evidenza
tecnica di conformità verso GDPR (artt. 5, 25, 32) e NIS2 (art. 21(2)) —
non è però l'unico scopo del tool, né richiede quel contesto per essere
utile.

## Pipeline

```
[server Domino]                [macchina di audit]
agent LotusScript      DXL      ruby bin/domino_audit_report.rb
DXLExportDesign  --->  file --> (DxlExtractor + 5 check)  --> report.md
(scheduled)                                       ^
                                          nessuna dipendenza esterna
                                          (solo stdlib Ruby, no Gemfile)
```

1. **`agents/DXLExportDesign.lss`** -- importare come agent scheduled su UN
   DB target (diritti Reader dovrebbero bastare, ACL inclusa -- vedi
   commento nel file), esporta in un file DXL **tutto il design possibile**
   (`SelectAllDesignElements(True)`: agent, script library, form, view,
   subform, page, outline, frameset, risorse immagine/Java, navigator,
   folder, database script, elementi misc) **più** l'ACL e le formule di
   replica (`SelectAllAdminNotes(True)`). Le action/pulsanti definiti
   direttamente su form e view non sono note separate: in DXL sono
   annidati dentro il form/view stesso. Le shared action (condivise tra
   piu' form/view) sono invece tutte figlie di un'unica nota
   `<sharedactions>` del database, coperta comunque da
   `SelectAllDesignElements`. **Deliberatamente mai `SelectDocuments`**:
   includerebbe i documenti dati reali (business/personali), l'opposto di
   cosa deve fare un tool di audit GDPR/NIS2. Gira interamente sul server,
   nessun accesso Designer richiesto per l'esecuzione periodica.
2. **`agents/DXLExportAllDatabases.lss`** (opzionale) -- stesso principio,
   ma orchestratore: enumera TUTTI gli `.nsf` del server
   (`NotesDbDirectory`) ed esegue l'export sopra su ciascuno, un file
   `<percorso-db-sanificato>_<timestamp>.dxl` per database, in una
   cartella dedicata. Esclude di default le mail personali (`mail/*.nsf`)
   e una lista di DB di sistema noti (`log.nsf`, `names.nsf`, ecc. --
   configurabile in testa al file). Pensato per un DB dedicato a questo
   scopo, non un'app esistente -- filename consigliato
   `domino-audit-hub.nsf`, Title "Domino Audit -- Export Hub" (gia'
   incluso come voce extra nella blacklist di default): il firmatario
   deve avere accesso almeno Reader su OGNI database del server, un
   cambio di postura rispetto all'agent singolo -- vedi il commento in
   testa al file per le implicazioni. **Non verificato su un server
   reale** (nessun ambiente
   Domino disponibile in questa sessione): in particolare se
   `GetFirstDatabase`/`GetNextDatabase` ricorre davvero nelle sottocartelle
   della data directory non e' confermato dalla documentazione consultata,
   solo assunto.

   **Protezione cross-certificate**: in ambienti multi-organizzazione, un
   DB con ACL/firmatari di un'altra organizzazione puo' far scattare una
   richiesta interattiva di creazione cross-certificate -- che non va MAI
   generata automaticamente (confermato con un test reale dell'utente da
   Designer: succede sia a `db.Open` sia per ogni elemento con firma
   diversa). Prima di costruire la note collection (quindi prima di
   toccare qualunque elemento firmato), l'agent legge l'ACL e salta
   l'intero DB se un'entry ha organizzazione diversa da quella del server
   (`NotesName.Organization`, solo parsing locale del nome -- nessun
   lookup/verifica, sicuro da chiamare). Fail-safe: se l'ACL non si legge
   per intero, il DB viene comunque saltato (mai un falso "procedi" su un
   controllo incompleto). **Copre il trigger "per elemento firmato"**,
   non necessariamente quello a `db.Open` stesso -- nessuna API espone il
   certificatore di un DB prima di aprirlo, quindi quel caso specifico
   resta da verificare sul server reale (potrebbe comportarsi diversamente
   da un test interattivo in Designer); se si ripresenta anche li',
   valutare un pre-check via Database Catalog (`catalog.nsf`, se
   mantenuto) prima di aprire il DB target.

   **Dipendenze (script library)**: entrambi gli agent usano `Use
   "LibSession"` (sessione/database corrente, condivisi e lazy-init) e
   `Use "LibSysLog"` (log su system log + file, stessa convenzione degli
   altri agent del DB) da `LotusScript/LibSession.lss` e
   `LotusScript/LibSysLog.lss` -- `LibSession` a sua volta usa
   `LotusScript/LibFieldAccess.lss`. Le tre script library vanno importate
   nel DB target (o nel DB hub) insieme all'agent, altrimenti la
   compilazione fallisce per `Use` non risolto.

   **Proprieta' agent in Designer (non nel codice)**: per entrambi gli
   agent, scheda Basics -- "When should this agent run?" = **Scheduled**;
   "Which document(s) should it act on?" = **None** (NON il default che
   Designer propone per un agent nuovo, "Run once (@Commands may be
   used)" -- quel target e' per esecuzione interattiva/client e non e'
   compatibile con un trigger schedulato/background: lasciato al
   default, l'Agent Manager rifiuta di caricare l'agent con
   `AMgr: Error attempting to load agent '...': Unsupported trigger and
   search in the background or embed`, errore verificato realmente
   dall'utente). Corretto usare None perche' nessuno dei due agent itera
   su `NotesDocumentCollection` del proprio database -- lavorano solo su
   `NotesNoteCollection` (design/ACL), del proprio DB o di database
   altrui via `NotesDbDirectory`.
3. **Trasporto del/i file DXL** dal server alla macchina che esegue il tool:
   non gestito da questo progetto (SCP/rsync/share di rete, a seconda di
   cosa gia' usate per altri repo). Gli agent scrivono solo su filesystem
   locale al server. **Dove finiscono i file**: `EXPORT_PATH`/`EXPORT_DIR`
   in entrambi gli agent sono percorsi *relativi* passati a
   `NotesStream.Open`, quindi si risolvono rispetto alla **data directory**
   del server Domino (es. `/local/notesdata/` su Linux,
   `C:\Domino\Data\` su Windows) -- non alla cartella del DB ne' a quella
   del client:
   - `DXLExportDesign.lss` -> `<data directory>/domino-audit-export.dxl`
   - `DXLExportAllDatabases.lss` -> `<data directory>/domino-audit-export/<file>_<timestamp>.dxl`
     (la cartella viene creata automaticamente se non esiste, `MkDir` in
     `EnsureExportDir`). Per un percorso diverso, sostituire le costanti
     con un percorso assoluto esplicito.

   **Il log dell'agent stampa il path assoluto**, non serve calcolarlo a
   mano: entrambi gli agent leggono la data directory via
   `session.GetEnvironmentString("Directory", True)` (valore di
   `Directory=` in `notes.ini`) e la compongono col percorso relativo
   (`JoinPath`) solo per il messaggio di log -- `NotesStream.Open`
   continua a ricevere il percorso relativo cosi' com'e', la composizione
   assoluta serve solo a leggersi il log senza ambiguita'.
4. **`bin/domino_audit_report.rb`** -- legge uno o piu' file/cartelle DXL,
   estrae il sorgente ricostruito per ogni design element (e i default dei
   campi form, l'inventario agent, l'ACL, la sicurezza dei campi form
   separatamente), applica i 5 controlli sul codice piu' la valutazione di
   rischio sugli agent da menu, scrive un report Markdown. Con
   `--dump-raw` scrive anche un JSON con tutti gli attributi grezzi di
   ogni design element trovato (vedi sezione dedicata sotto).

## Uso locale

Nessuna dipendenza da installare (solo stdlib Ruby, niente `bundle
install`):

```bash
ruby bin/domino_audit_report.rb \
  --input /percorso/export.dxl \
  --project-name "SmistaPEC" \
  --output report.md
```

`--input` ripetibile, accetta anche una cartella (cerca `*.dxl`
ricorsivamente). Exit code `2` se c'e' almeno un finding di severita' ALTA
o almeno un agent da menu a rischio ALTO (vedi sotto) -- pensato per un
futuro gate CI, oggi solo per script di controllo locali.

### Wrapper `bin/generate_report.sh`

Per il caso comune (un file DXL -> un report), invece di passare
`--project-name`/`--output` a mano ogni volta:

```bash
bin/generate_report.sh CUPv2_0_nsf_20260819_110154.dxl -o report/ -y
```

Il nome del report (titolo nel Markdown e base del nome dei file
generati) e' il nome del file DXL **senza il timestamp** appeso da
`DXLExportAllDatabases.lss` (`<nome>_<yyyymmdd>_<hhnnss>.dxl` ->
`<nome>`) -- sovrascrivibile con `-n`. `-o` sceglie la cartella di
output (default: quella corrente). `-y` genera anche un `<nome>.yaml`
con i metadati per [`SAN_md2pdf`](../SAN_md2pdf) (schema di
`SAN_md2pdf/metadata/metadata-esempio.yaml`): `source-file`/`date`/
`abstract`/`subhead` precompilati (questi ultimi due ricavati da
`title`/`path` dell'elemento `<database>` del DXL, se presenti), il
resto (`head`, `doc-code`, `author`, `team`) resta placeholder da
completare a mano. Propaga l'exit code del tool Ruby (`--help` per il
dettaglio delle opzioni).

## Applicativo analizzato

Sezione in testa al report (prima della Sintesi), sempre da metadati DXL
non da codice -- risponde a "cosa sto guardando", non "cosa hanno trovato
i controlli":

- **Scheda del database** -- titolo, percorso, Replica ID, versione ODS
  (struttura fisica del database, `odsversion` di `<databaseinfo>` --
  DIVERSA dalla versione dello schema DXL dell'export, `version` di
  `<database>`, non mostrata perche' non e' un dato sull'applicativo),
  numero di documenti dati, dimensione (unita' adattiva MB/GB), data di
  ultima modifica dati/design. Con piu' file in input (`--input` di una
  cartella con piu' `.dxl`), diventa una tabella con una riga per
  database invece di coppie campo/valore; le entry senza titolo ne'
  percorso (es. fixture sintetici senza `<database>` popolato) sono
  scartate, altrimenti sarebbero righe tutte vuote.
- **Composizione del design** -- conteggio per tipo di design element:
  non solo i 5 tipi che i controlli analizzano (script library/agent/
  form/view/shared action), ma anche quelli solo censiti (image
  resource/Java project/subform/page/outline/database script) -- utile
  per farsi un'idea di cosa contiene il database anche dove i controlli
  attuali non arrivano (es. quanti `<javaproject>`, vedi Limiti noti).

## ACL di default -- rischio (`lib/domino_audit/acl_default_risk.rb`)

In Sintesi (non solo dentro la tabella ACL completa, dove una singola
riga tra decine puo' passare inosservata): se l'entry `-Default-` (chi
NON e' elencato esplicitamente nell'ACL) o `Anonymous` (accesso web non
autenticato, se presente nell'export) hanno un livello diverso da
`noaccess`, viene segnalato **CRITICO**, con dettaglio se in piu':

- il livello concede modifica/eliminazione documenti (Author o
  superiore);
- ci sono "capacita' aggiuntive" concesse oltre al livello base
  (`deletedocs`, `createlsjavaagents`, ...);
- ci sono ruoli assegnati.

Mostrato sempre, anche quando e' `noaccess` (corretto) o quando l'entry
non e' nell'export -- stesso principio della tabella "Controllo |
Finding": distinguere "verificato, va bene" da "non verificato". Un
`-Default-`/`Anonymous` critico conta nell'exit code `2` allo stesso modo
di un finding ALTA o di un agent da menu a rischio ALTO.

Diverso da `menu_agent_risk.rb`: quello valuta il rischio di un
**singolo agent** incrociando i suoi `restrictions` con l'ACL; questo
valuta l'ACL **del database nel suo complesso**, indipendentemente dagli
agent presenti.

## Controlli implementati (v1)

| Check | Severita' | Cosa cerca |
|---|---|---|
| `hardcoded_credentials` | ALTA | `password`/`pwd`/`secret`/`token`/... = stringa letterale, nel corpo del codice (script library/agent/form/view/action/shared action) |
| `sql_injection` | ALTA | Query SQL con parola chiave dentro stringa `"..."` concatenata con `&` a una variabile |
| `hardcoded_field_default` | ALTA | Default di un campo Form: stringa letterale bare (non `@Formula`) su un nome campo sospetto (`password`/`pwd`/`secret`/`token`/...) |
| `pii_in_log` | MEDIA | Chiamata di log (`SysLog*Ctx`/`Log*`) con campo che sembra dato personale |
| `err_stale` | MEDIA | Blocco `On Error Resume Next` con operazione fallibile (`MkDir`/`Kill`/`CDbl`/...) senza `Err = 0` nel blocco -- vedi la memoria `feedback_lotusscript_err_stale` |

`hardcoded_field_default` e' diverso dagli altri: lavora su
`DxlExtractor::FieldDefault` (coppia nome-campo/formula estratta da
`field/code[@event='defaultvalue']/formula`), non sul sorgente appiattito
di un intero design element -- necessario perche' il nome del campo e' un
attributo XML, non testo nel corpo della formula.

Tutti euristici su regex/testo, non analisi semantica: falsi positivi e
negativi attesi, vedi sotto.

La Sintesi del report mostra sempre una tabella con tutti e 5 i controlli
e il relativo conteggio, **anche a zero** -- per distinguere esplicitamente
"controllo eseguito, nessun riscontro" da "controllo non eseguito"
(altrimenti, con zero finding totali, non c'era modo di saperlo dal solo
report).

## Agenti invocabili dal menu Actions (inventario + rischio)

Sezione separata dai 5 controlli sopra: non analizza codice, ma metadati
DXL (`lib/domino_audit/menu_agent_risk.rb`). Elenca gli agent con
`trigger` `actionsmenu`/`agentlist` (un utente puo' lanciarli manualmente
dal client), incrociando il loro livello di sicurezza (`restrictions`:
`restricted`/`unrestricted`/`fulladminunrestricted`) con l'ACL del
database:

| Rischio | Condizione |
|---|---|
| **ALTO** | Sicurezza `unrestricted`/`fulladminunrestricted` **e** l'entry di default dell'ACL (o `Anonymous`) ha accesso diverso da `noaccess` -- chi non e' elencato esplicitamente puo' comunque eseguirlo |
| **MEDIO** | Sicurezza elevata ma l'ACL non concede accesso di default/Anonymous -- solo utenti esplicitamente elencati (qualunque livello) potrebbero eseguirlo |
| basso | Sicurezza `restricted` (default) |
| sconosciuto | ACL non presente nell'export (agent export generato senza `SelectACL`) |

**Perche' non "chiunque puo' eseguirlo" in senso assoluto**: la tabella
copre trigger + `restrictions` + ACL del database, che e' gia' piu' di
quanto dica il solo DXL degli agent. Non copre pero': la lista server
"Esegui agent con restrizioni/non firmati" (documento server, decide se
il firmatario e' comunque autorizzato anche con diritti `restricted`
sull'agent) ne' l'Execution Control List (ECL) del singolo client (decide
se quel client si fida del firmatario per le operazioni riservate) --
entrambe non sono nel DXL del database, servono un export/controllo
separato lato server/workstation.

Se un agent ha `runonbehalfof` (esegue sotto l'autorita' di un'identita'
diversa dal firmatario -- tipico per agent schedulati) o
`runaswebuser='true'` (diritti limitati al livello dell'utente web
corrente), compare come nota sotto la tabella.

## ACL del database e sicurezza documenti (form)

Due sezioni aggiuntive, sempre da metadati DXL non da codice:

- **ACL del database** -- due tabelle di riepilogo (per tipo entry:
  person/server/group/unspecified; per livello: manager/editor/reader/...)
  separate, seguite dalla tabella completa di tutte le `<aclentry>`, col
  livello, i ruoli concessi e le "capacita' aggiuntive"
  (`createlsjavaagents`, `deletedocs`, ... — override espliciti oltre a
  cio' che il livello implica di default: es. un Editor con
  `createlsjavaagents=true` puo' creare agent LotusScript/Java pur non
  essendo Manager/Designer).
- **Sicurezza documenti (form)** -- per ogni form: presenza di un campo
  Readers/Authors (controllo di accesso al singolo documento,
  indipendente dall'ACL del DB -- un form senza campo Readers rende ogni
  documento visibile a chiunque abbia accesso in lettura al DB), campi
  `seal` (cifrati)/`sign` (firmati)/`protected`, e flag `anonymous` del
  form (autore non tracciato -- va nella direzione opposta
  dell'accountability GDPR art. 5, non necessariamente un problema, da
  valutare caso per caso).

## Dump grezzo (`--dump-raw`)

`bin/domino_audit_report.rb --dump-raw dump.json` scrive, oltre al report,
un JSON con **tutti** gli attributi XML dei design element trovati --
agent/form/field/view/shared action/acl/aclentry/role, e da quando
l'agent usa `SelectAllDesignElements` anche subform/page/frameset/folder/
navigator/imageresource/databasescript/outline/javaproject/servlet/
javaapplet/sharedfield/help* (elenco tag confermato via indice del Domino
DTD, non verificato singolarmente su un export reale per ognuno -- un tag
assente nel DXL non produce risultati, senza errore). Serve a non dover
rifare un export dal server ogni volta che emerge una domanda su un
attributo DXL non ancora integrato nel report: si interroga il dump (jq,
Ruby) invece di tornare a chiedere un nuovo export. Implementato in
`lib/domino_audit/raw_dump.rb`. Deliberatamente non curato/interpretato --
va letto sapendo cosa si cerca, non e' pensato per finire nel report
Markdown.

**Gia' pagato sull'export reale**: rieseguendo `--dump-raw` sullo stesso
export dopo l'estensione dei tag e' comparso 1 elemento `javaproject` --
codice Java nell'applicativo, completamente fuori dalla copertura dei 5
controlli attuali (che analizzano solo LotusScript/formula). Non ancora
seguito con un check dedicato, ma e' esattamente il tipo di scoperta che
il dump grezzo doveva rendere possibile senza un nuovo export.

## Limiti noti (validati con un run reale sui `.lss` locali)

- **`hardcoded_credentials` falsifica su costanti che sono *nomi di
  campo*, non segreti**: `Private Const FIELD_PWD = "ORAPROTOPWD"` in
  `LibOracleConfig.lss` genera un finding ALTA, ma `"ORAPROTOPWD"` e' il
  nome del campo Notes che contiene la password, non la password stessa.
  Da rivedere a mano ogni finding di questo check, non solo fidarsi del
  report.
- **`pii_in_log` e' rumoroso su campi dal nome generico**: la regex sui
  nomi campo (`NOME`, `MITTENTE`, ...) intercetta anche usi non personali
  (`Nome=" & attachmentName`, nome di un file/vista, non di una persona).
  Utile come punto di partenza per revisione manuale, non come classifica
  affidabile in automatico -- l'elenco `PII_FIELD` in
  `lib/domino_audit/checks/pii_in_log.rb` va probabilmente ristretto per
  applicativo.
- **`sql_injection`/`err_stale` sembrano piu' precisi**: sul run di prova
  contro `LotusScript/*.lss` locali hanno trovato query dinamiche reali
  (`Connection Library.lss`, `LibMailOracle.lss`,
  `LibSalesforceOracle.lss`) e blocchi `MkDir`/`Kill`/`CDbl` senza reset
  `Err` gia' noti da [[feedback_lotusscript_err_stale]].
- Non copre ACL database, configurazione server (TLS, Internet Site), ID
  Vault/password policy, encryption locale: verifiche organizzative
  separate, non automatizzabili da un tool di analisi codice.

## Validazione contro un export reale (2026-08-18)

Testato su un export reale generato da `DXLExportDesign.lss` (Domino
12.0.2, `protocollo.nsf`, 85 agent + 17 script library, ~2.6 MB DXL). Trovato e
corretto un bug reale nell'estrazione: il codice non e' testo diretto
dell'elemento `<code>`, ma di un `<lotusscript>` annidato dentro
(`<code event='...'><lotusscript>...codice...</lotusscript></code>`) --
`element.text` di REXML restituisce `nil` in quel caso (il primo figlio non
e' un nodo testo), serve raccogliere tutti i nodi testo discendenti
(`.//text()`) per ricostruire il sorgente. Corretto in
`lib/domino_audit/dxl_extractor.rb`.

Sul run reale: `sql_injection` ed `err_stale` hanno trovato problemi
plausibili (query dinamiche in `Connection Library`/`LibMailOracle`/
`LibSalesforce`, blocchi `MkDir`/`Kill`/`CDbl` senza reset `Err`).
`hardcoded_credentials`/`pii_in_log` non hanno trovato nulla in
quest'applicativo -- verificato che non e' un bug del parser (i pattern
"pwd" nel DXL grezzo sono rumore Base64 di allegati binari, fuori dagli
elementi `<code>`, correttamente esclusi).

L'export usato per il test (contiene codice del design di un NSF di
produzione) non e' incluso nel repo -- solo i fixture sintetici in
`examples/sample/`.

**Nota**: quell'export non conteneva form/view/shared action/ACL (l'agent,
all'epoca del test, selezionava solo script library + agent), quindi
form/view/action/shared action/`hardcoded_field_default`/tabella agenti-
da-menu sono verificati solo su fixture sintetici
(`examples/sample/sample_form.dxl`, `examples/sample/sample_sharedaction.dxl`,
`examples/sample/sample_acl.dxl`), non su un export reale. La struttura
DXL usata (`field/code[@event='defaultvalue']/formula`, action annidate
in form/view/`<sharedactions>`, `<acl>`/`<aclentry>` con attributi
`level`/`type`/`default`) e' confermata da documentazione ufficiale HCL,
ma non ancora osservata su un export reale con form/shared action/ACL
popolati.

Sull'export reale che abbiamo (senza `<acl>`, generato prima di aggiungere
`SelectACL`), la tabella agenti-da-menu ha comunque prodotto un risultato
concreto e corretto: 74 agent (48 `actionsmenu` + 26 `agentlist`) su 85, di
cui 9 con `restrictions='fulladminunrestricted'` -- tutti correttamente
etichettati "sconosciuto (ACL non nell'export)", non un falso "basso",
perche' l'ACL manca in quell'export. Serve un nuovo export con l'agent
aggiornato per risolvere quei 9 in ALTO/MEDIO/basso.

Anche `runonbehalfof`/`runaswebuser` hanno prodotto un risultato reale
appena aggiunti (non solo su fixture): l'agent `provaEmailPDF` (uno dei 9
`fulladminunrestricted` sopra) ha `runonbehalfof='CN=administrator/O=smatorino'`
-- esegue sotto un'identita' diversa dal proprio firmatario
(`CN=admin5/O=smatorino`), invisibile prima di questa estensione.
ACL/sicurezza-form (roles/capabilities, Readers/Authors/seal/sign/protected)
restano verificati solo su fixture sintetico
(`examples/sample/sample_security.dxl`), quell'export non ha form.

## Struttura

```
agents/DXLExportDesign.lss        # agent server-side, export DXL di UN database (SelectAllDesignElements + SelectAllAdminNotes)
agents/DXLExportAllDatabases.lss  # agent orchestratore: come sopra su TUTTI gli .nsf del server (NotesDbDirectory) -- non verificato su server reale
lib/domino_audit/
  dxl_extractor.rb                 # DXL -> sorgente + field default/agent inventory/ACL/field security/form info
  menu_agent_risk.rb               # incrocia agent inventory + ACL -> rischio per agent da menu
  acl_default_risk.rb              # -Default-/Anonymous: hanno accesso al database? (indipendente dagli agent)
  raw_dump.rb                      # dump JSON di TUTTI gli attributi (--dump-raw), non curato
  finding.rb
  checks/*.rb                      # 5 controlli, uno per file
  report.rb                        # Markdown
bin/domino_audit_report.rb              # entry point CLI
bin/generate_report.sh                   # wrapper: nome report = nome file DXL senza timestamp, opzionale YAML per SAN_md2pdf
examples/sample/sample.dxl               # fixture sintetico script library/agent
examples/sample/sample_form.dxl          # fixture sintetico form/view/action/field default
examples/sample/sample_sharedaction.dxl  # fixture sintetico shared action
examples/sample/sample_acl.dxl           # fixture sintetico agent inventory + ACL
examples/sample/sample_security.dxl      # fixture sintetico ACL roles/capabilities + sicurezza form + impersonazione agent
```

## Prossimo passo

- Rifinire `pii_in_log`/`hardcoded_credentials` (elenco campi PII troppo
  generico, vedi Limiti noti sopra).
- Validare form/view/action/shared action/`hardcoded_field_default`/ACL/
  sicurezza-form su un export reale con form popolati (serve un nuovo
  export con l'agent aggiornato, l'attuale in
  `LotusScript/domino-audit-export.dxl` non ha form -- risolverebbe anche
  i 9 agent `fulladminunrestricted` oggi "sconosciuto").
- **Compilare e testare `DXLExportAllDatabases.lss` su un DB dedicato
  reale**: mai eseguito contro un server Domino vero, comportamento di
  `NotesDbDirectory`/apertura dei DB non verificato empiricamente. In
  particolare verificare se il trigger cross-certificate si presenta
  ancora a `db.Open` su un vero task "Run on server" (diverso da un test
  interattivo in Designer) -- se si', serve il pre-check via
  `catalog.nsf` descritto sopra.
- Valutare un check dedicato al codice Java (`javaproject`), trovato
  nell'export reale con `--dump-raw` e oggi non analizzato da nessuno dei
  5 controlli.
- Valutare se/quando trasformare il progetto in repo git (eventualmente
  pushato come `gem-audit`).
