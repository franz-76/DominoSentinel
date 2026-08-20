# frozen_string_literal: true

module DominoAudit
  class Report
    SEVERITY_LABEL = { high: "ALTA", medium: "MEDIA", low: "BASSA" }.freeze
    CHECK_LABEL = {
      hardcoded_credentials: "Credenziali hardcoded",
      sql_injection: "SQL injection (query concatenata)",
      pii_in_log: "Dati personali nei log",
      err_stale: "Err stale (On Error Resume Next senza reset)",
      hardcoded_field_default: "Default campo hardcoded"
    }.freeze

    RISK_LABEL = {
      alto: "ALTO",
      medio: "MEDIO",
      basso: "basso",
      sconosciuto: "sconosciuto (ACL non nell'export)"
    }.freeze

    # Ordine ed etichette per "Composizione del design": prima i tipi che
    # i controlli analizzano davvero (contati da @elements), poi quelli
    # solo censiti (contati da @composition_counts, vedi
    # DxlExtractor::EXTRA_COMPOSITION_TAGS).
    COMPOSITION_LABEL = {
      "view" => "View",
      "agent" => "Agent",
      "form" => "Form",
      "scriptlibrary" => "Script library",
      "sharedaction" => "Shared action",
      "imageresource" => "Image resource",
      "javaproject" => "Java project",
      "subform" => "Subform",
      "page" => "Page",
      "outline" => "Outline",
      "databasescript" => "Database script"
    }.freeze

    def initialize(project_name:, elements:, findings:, metadata: {}, menu_agent_rows: [],
                   acl_entries: [], field_security: [], form_info: [],
                   database_info: [], composition_counts: {}, acl_default_risk: [])
      @project_name = project_name
      @elements = elements
      @findings = findings
      @metadata = metadata
      @menu_agent_rows = menu_agent_rows
      @acl_entries = acl_entries
      @field_security = field_security
      @form_info = form_info
      @database_info = database_info
      @composition_counts = composition_counts
      @acl_default_risk = acl_default_risk
    end

    def to_markdown
      lines = []
      lines << "# Domino audit report -- #{@project_name}"
      lines << ""
      lines << "Evidenza tecnica per GDPR (artt. 5, 25, 32) e NIS2 (art. 21(2)):"
      lines << "analisi statica del codice (LotusScript e formula) esportato in DXL"
      lines << "da script library, agent, form e view (incluse le action/pulsanti"
      lines << "annidati), piu' i default hardcoded sui campi dei form e chi puo'"
      lines << "eseguire gli agent dal menu Actions (trigger + livello sicurezza +"
      lines << "ACL del database). **Non sostituisce** una code review manuale ne'"
      lines << "una valutazione di configurazione server (fuori scope di questo"
      lines << "strumento)."
      lines << ""
      lines << metadata_section
      lines.concat(application_section)
      lines << "## Sintesi"
      lines << ""
      lines << "- Design element analizzati: #{@elements.size}"
      lines << "- Finding totali: #{@findings.size} (ALTA: #{count(:high)}, MEDIA: #{count(:medium)}, BASSA: #{count(:low)})"
      lines << ""
      lines.concat(acl_default_risk_lines)
      lines << "| Controllo | Finding |"
      lines << "|---|---|"
      CHECK_LABEL.each do |check, label|
        lines << "| #{label} | #{findings_by_check(check)} |"
      end
      lines << ""

      if @findings.empty?
        lines << "Nessun finding sui controlli implementati (v1: credenziali"
        lines << "hardcoded, SQL injection per concatenazione, dati personali"
        lines << "nei log, `Err` stale, default campo hardcoded). Non e'"
        lines << "garanzia di assenza di problemi al di fuori di questi controlli."
        lines << ""
      else
        lines << "## Finding per elemento"
        lines << ""
        @findings.group_by(&:design_element).sort.each do |name, group|
          lines << "### #{name}"
          lines << ""
          group.sort_by { |f| [severity_rank(f.severity), f.line || 0] }.each do |f|
            location = f.line ? " (riga #{f.line})" : ""
            lines << "- **[#{SEVERITY_LABEL[f.severity]}] #{CHECK_LABEL[f.check]}**#{location}: #{f.message}"
            lines << "  ```"
            lines << "  #{f.snippet}"
            lines << "  ```"
          end
          lines << ""
        end
      end

      lines.concat(menu_agent_section)
      lines.concat(acl_section)
      lines.concat(form_security_section)

      lines << "## Limiti noti"
      lines << ""
      lines << "- Copertura: 5 controlli euristici su pattern regex/testo, non"
      lines << "  analisi semantica -- falsi positivi e negativi possibili."
      lines << "- La tabella agenti invocabili dal menu copre trigger/livello"
      lines << "  sicurezza/ACL del database, non la lista server \"Esegui agent"
      lines << "  con restrizioni/non firmati\" (documento server) ne' l'ECL del"
      lines << "  singolo client -- entrambe fuori dalla portata di un export DXL"
      lines << "  lato database."
      lines << "- Non copre configurazione server (TLS, Internet Site), ID"
      lines << "  Vault/password policy, encryption locale: verifiche"
      lines << "  organizzative separate."
      lines << "- Un finding ALTA/MEDIA e' un indizio da verificare a mano, non"
      lines << "  una conferma; l'assenza di finding non e' garanzia di assenza"
      lines << "  del problema al di fuori dei pattern coperti."
      lines << "- Uno script library Java (`<javaproject>`) rientra comunque nella"
      lines << "  scansione testuale (il codice Java e' incluso nel sorgente"
      lines << "  analizzato), ma i pattern dei controlli sono tarati su sintassi"
      lines << "  LotusScript (`On Error Resume Next`, concatenazione SQL con `&`):"
      lines << "  equivalenti Java (es. `catch` vuoto, concatenazione SQL con `+`)"
      lines << "  non sono riconosciuti da err_stale/sql_injection -- solo"
      lines << "  hardcoded_credentials/pii_in_log (pattern agnostici dal linguaggio)"
      lines << "  coprono comunque il codice Java."
      lines << "- BASSA (introdotta per hardcoded_credentials/sql_injection/"
      lines << "  pii_in_log) segnala un match su una riga commentata (codice"
      lines << "  disattivato, non in esecuzione) -- non conta come ALTA/MEDIA"
      lines << "  nel codice di uscita del comando, ma resta visibile nel report."
      lines << ""

      lines.join("\n")
    end

    private

    def menu_agent_section
      return [] if @menu_agent_rows.empty?

      lines = ["## Agenti invocabili dal menu Actions", ""]
      lines << "Agent con trigger `actionsmenu`/`agentlist` (un utente puo' lanciarli"
      lines << "manualmente dal client, se li vede). Rischio ALTO/MEDIO solo se il"
      lines << "livello di sicurezza dell'agent e' `unrestricted`/`fulladminunrestricted`"
      lines << "-- ALTO se in piu' l'ACL del database concede accesso (diverso da"
      lines << "`noaccess`) a chi non e' elencato esplicitamente o all'utente Anonymous."
      lines << ""
      lines << "| Agent | Trigger | Sicurezza | Firmato da | Rischio |"
      lines << "|---|---|---|---|---|"

      @menu_agent_rows.sort_by { |r| [risk_rank(r.risk), r.name] }.each do |r|
        lines << "| #{r.name} | `#{r.trigger}` | `#{r.restrictions}` | #{r.signed_by || '?'} | **#{RISK_LABEL[r.risk]}** |"
      end
      lines << ""

      high_or_medium = @menu_agent_rows.select { |r| %i[alto medio].include?(r.risk) }
      if high_or_medium.any?
        lines << "ACL usata per la valutazione: entry di default #{acl_summary(@menu_agent_rows.first)}."
        lines << ""
      end

      impersonating = @menu_agent_rows.select { |r| r.run_on_behalf_of || r.run_as_web_user }
      if impersonating.any?
        lines << "**Nota**: i seguenti agent hanno un'identita' di esecuzione diversa dal" \
                 " firmatario/utente corrente:"
        impersonating.each do |r|
          detail = [
            (r.run_on_behalf_of ? "esegue per conto di #{r.run_on_behalf_of}" : nil),
            (r.run_as_web_user ? "limitato ai diritti dell'utente web corrente" : nil)
          ].compact.join(", ")
          lines << "- #{r.name}: #{detail}"
        end
        lines << ""
      end

      lines
    end

    def acl_section
      return [] if @acl_entries.empty?

      lines = ["## ACL del database", ""]
      lines.concat(acl_summary_by_type)
      lines.concat(acl_summary_by_level)
      lines << "| Entry | Livello | Tipo | Default | Ruoli | Capacita' aggiuntive |"
      lines << "|---|---|---|---|---|---|"
      @acl_entries.sort_by { |e| [e.default ? 0 : 1, e.name.to_s] }.each do |e|
        roles = Array(e.roles).join(", ")
        roles = "--" if roles.empty?
        caps = Array(e.capabilities).join(", ")
        caps = "--" if caps.empty?
        name = e.default ? "#{e.name} (default)" : e.name
        lines << "| #{name} | `#{e.level}` | #{e.type} | #{e.default ? 'si' : ''} | #{roles} | #{caps} |"
      end
      lines << ""
      lines << "\"Capacita' aggiuntive\" sono override espliciti oltre a cio' che il"
      lines << "livello implica di default (es. un Editor con `createlsjavaagents`"
      lines << "puo' creare agent LotusScript/Java pur non essendo Manager/Designer)."
      lines << ""

      lines
    end

    def form_security_section
      return [] if @field_security.empty? && @form_info.empty?

      lines = ["## Sicurezza documenti (form)", ""]
      lines << "Controllo di accesso a livello di singolo documento (indipendente"
      lines << "dall'ACL del database): presenza di campi Readers/Authors, campi"
      lines << "cifrati (`seal`)/firmati (`sign`)/protetti, e form anonimi (autore"
      lines << "non tracciato -- opposto dell'accountability GDPR art. 5, da"
      lines << "valutare caso per caso, non necessariamente un problema)."
      lines << ""
      form_names = (@form_info.map(&:name) + @field_security.map(&:form_name)).uniq.sort
      rows = form_names.map do |name|
        info = @form_info.find { |f| f.name == name }
        fields = @field_security.select { |f| f.form_name == name }
        readers = fields.select { |f| f.type == "readers" }.map(&:field_name)
        authors = fields.select { |f| f.type == "authors" }.map(&:field_name)
        protected_fields = fields.select { |f| f.seal || f.sign || f.protected }.map do |f|
          flags = [(f.seal ? "seal" : nil), (f.sign ? "sign" : nil), (f.protected ? "protected" : nil)].compact.join("/")
          "#{f.field_name} (#{flags})"
        end
        { name: name, anonymous: info&.anonymous, readers: readers, authors: authors, protected_fields: protected_fields }
      end

      # Riepilogo in testa: con decine di form la tabella sotto e' facile
      # da scorrere senza notare che TUTTI (o quasi) mancano di un campo
      # Readers -- validato su un export reale (CUPv2.0.nsf, applicativo
      # ospedaliero): 47 form su 47 senza alcun campo Readers, invisibile
      # senza questo conteggio esplicito.
      without_readers = rows.count { |r| r[:readers].empty? }
      if without_readers.positive?
        lines << "**#{without_readers}/#{rows.size} form non hanno un campo Readers** -- nessun " \
                 "controllo di accesso a livello di singolo documento per quei form " \
                 "(chiunque abbia accesso al database in lettura legge questi documenti, " \
                 "indipendentemente dal ruolo)."
        lines << ""
      end

      lines << "| Form | Anonymous | Campo Readers | Campo Authors | Campi seal/sign/protected |"
      lines << "|---|---|---|---|---|"
      rows.each do |r|
        lines << "| #{r[:name]} | #{r[:anonymous] ? 'si' : ''} | #{r[:readers].any? ? r[:readers].join(', ') : '**nessuno**'} " \
                 "| #{r[:authors].any? ? r[:authors].join(', ') : '--'} " \
                 "| #{r[:protected_fields].any? ? r[:protected_fields].join(', ') : '--'} |"
      end
      lines << ""

      lines
    end

    # Due tabelle separate (per tipo, per livello), non una sola tabella
    # affiancata: piu' semplice da leggere e da rendere in PDF (Pandoc/
    # Typst) rispetto a colonne multiple non correlate nella stessa riga.
    def acl_summary_by_type
      counts = @acl_entries.group_by { |e| e.type.to_s.empty? ? "unspecified" : e.type }.transform_values(&:size)
      lines = ["### ACL -- riepilogo per tipo", "", "| Tipo | N. |", "|---|---|"]
      counts.sort_by { |type, n| [-n, type] }.each { |type, n| lines << "| #{type} | #{n} |" }
      lines << ""
      lines
    end

    ACL_LEVEL_ORDER = %w[manager designer editor author reader depositor noaccess].freeze

    def acl_summary_by_level
      counts = @acl_entries.group_by { |e| e.level.to_s.empty? ? "non specificato" : e.level }.transform_values(&:size)
      lines = ["### ACL -- riepilogo per livello", "", "| Livello | N. |", "|---|---|"]
      counts.sort_by { |level, n| [ACL_LEVEL_ORDER.index(level) || 99, -n] }.each { |level, n| lines << "| `#{level}` | #{n} |" }
      lines << ""
      lines
    end

    # "## Applicativo analizzato": cosa si sta guardando (titolo, path,
    # dimensione, versione ODS...) e di cosa e' fatto il design (quanti
    # form/agent/view/... anche i tipi che i controlli non analizzano),
    # non cosa i controlli hanno trovato -- quello resta in Sintesi.
    def application_section
      return [] if @database_info.empty? && @elements.empty?

      lines = ["## Applicativo analizzato", ""]
      lines.concat(database_info_table)
      lines << "### Composizione del design"
      lines << ""
      lines.concat(composition_table)
      lines
    end

    def database_info_table
      # Scarta le entry senza titolo NE' path: su fixture sintetici minimi
      # (<database> senza attributi) sarebbero righe tutte "--"/0, zero
      # informazione, rumore puro in una tabella multi-riga.
      populated = @database_info.reject { |db| db.title.to_s.empty? && db.path.to_s.empty? }
      return [] if populated.empty?

      if populated.size == 1
        db = populated.first
        lines = ["| Campo | Valore |", "|---|---|"]
        lines << "| Titolo | #{blank_dash(db.title)} |"
        lines << "| Percorso (path) | #{blank_dash(db.path)} |"
        lines << "| Replica ID | #{blank_dash(db.replica_id)} |"
        lines << "| Versione ODS (struttura file) | #{db.ods_version || '--'} |"
        lines << "| Documenti (dati) | #{format_int(db.num_documents)} |"
        lines << "| Dimensione | #{format_disk_space(db.disk_space_bytes, db.percent_used)} |"
        lines << "| Dati modificati il | #{format_dxl_datetime(db.data_modified)} |"
        lines << "| Design modificato il | #{format_dxl_datetime(db.design_modified)} |"
        lines << ""
        lines
      else
        lines = ["| Titolo | Percorso | ODS | Documenti | Dimensione | Dati mod. | Design mod. |", "|---|---|---|---|---|---|---|"]
        populated.each do |db|
          lines << "| #{blank_dash(db.title)} | #{blank_dash(db.path)} | #{db.ods_version || '--'} " \
                   "| #{format_int(db.num_documents)} | #{format_disk_space(db.disk_space_bytes, db.percent_used)} " \
                   "| #{format_dxl_datetime(db.data_modified)} | #{format_dxl_datetime(db.design_modified)} |"
        end
        lines << ""
        lines
      end
    end

    def composition_table
      core_counts = @elements.group_by(&:kind).transform_values(&:size)
      all_counts = core_counts.merge(@composition_counts)
      lines = ["| Tipo elemento | Conteggio |", "|---|---|"]
      COMPOSITION_LABEL.each do |tag, label|
        lines << "| #{label} | #{format_int(all_counts[tag] || 0)} |"
      end
      lines << ""
      lines
    end

    def blank_dash(value)
      value.to_s.empty? ? "--" : value
    end

    def format_int(value)
      n = value.to_s.to_i
      n.to_s.reverse.gsub(/(\d{3})(?=\d)/, '\1.').reverse
    end

    def format_disk_space(bytes_str, percent_str)
      return "--" if bytes_str.to_s.empty?

      bytes = bytes_str.to_f
      gb = bytes / (1024**3)
      # Unita' adattiva: molti DB di test/appoggio sono sotto 1 GB, dove
      # "0.0 GB" e' inutile -- MB sotto 1 GB, GB altrimenti.
      size_str = gb >= 1 ? format("%.1f GB", gb) : format("%.1f MB", bytes / (1024**2))
      return size_str if percent_str.to_s.empty?

      "#{size_str} (#{format('%.1f%%', percent_str.to_f)} occupato)"
    end

    # Formato datetime DXL: "YYYYMMDDTHHMMSS,ff+TZ" -- qui basta la data
    # (giorno di ultima modifica dati/design), non l'ora esatta.
    def format_dxl_datetime(value)
      return "--" if value.to_s.empty?

      m = value.to_s.match(/\A(\d{4})(\d{2})(\d{2})/)
      m ? "#{m[1]}-#{m[2]}-#{m[3]}" : "--"
    end

    # Frase incapsulata per intero (non un sostantivo da comporre con una
    # preposizione a parte): "Anonymous" comincia con un articolo/nome che
    # roverebbe l'elisione italiana se concatenato a mano dopo "a"/"per"
    # (es. "a l'accesso", "a gli utenti") -- piu' semplice e robusto tenere
    # la frase gia' corretta qui che tentare la concordanza a runtime.
    ACL_DEFAULT_ENTRY_CONTEXT = {
      "-Default-" => "si applica a chi non e' elencato esplicitamente nell'ACL",
      "Anonymous" => "riguarda l'accesso web non autenticato"
    }.freeze

    # Evidenzia in Sintesi (non solo dentro la tabella ACL completa, dove
    # una singola riga tra decine puo' passare inosservata) se -Default-/
    # Anonymous hanno accesso al database -- sempre mostrato, anche
    # quando e' `noaccess` (corretto), per lo stesso motivo della tabella
    # "Controllo | Finding": distinguere "verificato, va bene" da "non
    # verificato".
    def acl_default_risk_lines
      return [] if @acl_default_risk.empty?

      lines = @acl_default_risk.flat_map { |f| acl_default_finding_lines(f) }
      lines << ""
      lines
    end

    def acl_default_finding_lines(f)
      context = ACL_DEFAULT_ENTRY_CONTEXT[f.entry_name] || ""

      unless f.present
        detail = f.entry_name == "-Default-" ? "non presente nell'export -- verificare separatamente" \
                                               : "non presente nell'ACL -- l'eventuale accesso anonimo web ricade sul livello di default"
        return ["- `#{f.entry_name}`: #{detail}."]
      end

      unless AclDefaultRisk.critical?(f)
        return ["- `#{f.entry_name}`: `#{f.level}` (#{context}) -- nessun accesso implicito. Corretto."]
      end

      out = ["**CRITICO -- `#{f.entry_name}`**: livello `#{f.level}` (#{context}) -- accesso concesso."]
      out << "  - Puo' modificare/eliminare documenti esistenti (livello Author o superiore)." if f.can_modify
      out << "  - Deroghe concesse oltre al livello base: `#{f.capabilities.join('`, `')}`." if f.capabilities.any?
      out << "  - Ruoli assegnati: #{f.roles.join(', ')}." if f.roles.any?
      out
    end

    def findings_by_check(check)
      @findings.count { |f| f.check == check }
    end

    def acl_summary(row)
      parts = []
      parts << "livello `#{row.acl_default_level}`" if row.acl_default_level
      parts << "Anonymous livello `#{row.anonymous_level}`" if row.anonymous_level
      parts.empty? ? "non trovata nell'export" : parts.join(", ")
    end

    def risk_rank(risk)
      { alto: 0, medio: 1, sconosciuto: 2, basso: 3 }.fetch(risk, 9)
    end

    def metadata_section
      return "" if @metadata.empty?

      lines = ["## Metadati", ""]
      @metadata.each { |k, v| lines << "- **#{k}**: #{v}" }
      lines << ""
      lines.join("\n")
    end

    def count(severity)
      @findings.count { |f| f.severity == severity }
    end

    def severity_rank(severity)
      { high: 0, medium: 1, low: 2 }.fetch(severity, 9)
    end
  end
end
