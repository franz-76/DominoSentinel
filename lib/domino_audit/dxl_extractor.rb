# frozen_string_literal: true

require "rexml/document"
require_relative "dxl_document_cache"

module DominoAudit
  # Estrae il sorgente LotusScript ricostruito per ogni script library/agent
  # da uno o piu' file DXL (esportati da agents/DXLExportDesign.lss).
  #
  # Validato contro un export reale (Domino 12.0.2, 85 agent + 17 script
  # library): il codice non e' testo diretto di <code>, ma di un
  # <lotusscript> annidato dentro -- serve estrarre tutti i nodi testo
  # discendenti (XPath .//text()), non il .text del solo <code>.
  class DxlExtractor
    Element = Struct.new(:name, :kind, :source, keyword_init: true)
    # Un default di campo hardcoded: name/formula sul singolo <field> di un
    # <form>, a differenza di Element non e' appiattito nel resto del
    # sorgente -- serve l'associazione nome-campo/formula per il check
    # dedicato (vedi checks/hardcoded_field_default.rb).
    FieldDefault = Struct.new(:form_name, :field_name, :formula, keyword_init: true)
    # Metadati di sicurezza di un agent (attributi DXL, non codice): a chi e'
    # visibile (trigger), con quali diritti (restrictions) e chi lo ha
    # firmato -- serve a valutare chi puo' eseguirlo dal menu Actions, non
    # cosa fa il codice.
    # run_on_behalf_of: per agent schedulati/da mail, esegue sotto
    # l'autorita' di questa identita' invece che del firmatario.
    # run_as_web_user: limita i diritti al livello dell'utente web corrente.
    AgentInfo = Struct.new(
      :name, :trigger, :restrictions, :signed_by, :public_access, :hide,
      :run_on_behalf_of, :run_as_web_user,
      keyword_init: true
    )
    # Una entry ACL del database: name/level/type + se e' l'entry di default
    # (chi NON e' elencato esplicitamente prende questo livello). roles:
    # ruoli concessi a questa entry oltre al livello base. capabilities:
    # SOLO le capacita' esplicitamente concesse in DXL (createlsjavaagents,
    # deletedocs, ...) che vanno oltre cio' che il livello implica di
    # default -- il segnale di sicurezza e' l'override, non il valore.
    AclEntry = Struct.new(:name, :level, :type, :default, :roles, :capabilities, keyword_init: true)
    # Sicurezza di un singolo campo di un form: type (readers/authors/
    # password/... determina controllo di accesso a livello di documento),
    # seal (campo cifrato), sign (campo firmato), protected (non modificabile
    # da utenti Author). Diverso da FieldDefault: qui interessa OGNI campo,
    # non solo quelli con una defaultvalue.
    FieldSecurity = Struct.new(:form_name, :field_name, :type, :seal, :sign, :protected, keyword_init: true)
    # anonymous: il form protegge l'identita' di chi crea/modifica il
    # documento (autore non tracciato) -- compromesso opposto
    # all'accountability GDPR (art. 5), da segnalare, non necessariamente
    # un problema.
    FormInfo = Struct.new(:name, :anonymous, keyword_init: true)
    # Metadati del database stesso (attributi di <database>/<databaseinfo>,
    # non del design al suo interno) -- per la scheda "Applicativo
    # analizzato" del report: cosa si sta guardando, non cosa contiene.
    # ods_version e' la versione della struttura fisica del database
    # (odsversion di <databaseinfo>), DIVERSA dalla versione dello schema
    # DXL stesso (attributo `version` di <database>, es. "11.0" per il
    # formato XML di export) -- quest'ultima non e' catturata qui perche'
    # non e' un dato sull'applicativo, solo sul formato dell'export.
    DatabaseInfo = Struct.new(
      :title, :path, :replica_id, :ods_version, :disk_space_bytes,
      :percent_used, :num_documents, :data_modified, :design_modified,
      keyword_init: true
    )

    ELEMENT_TAGS = %w[scriptlibrary agent form view].freeze
    # Tipi di design element contati per la sezione "Composizione del
    # design" ma non estratti come Element (niente sorgente/nome utile ai
    # controlli attuali -- solo il conteggio, per dare un'idea completa di
    # cosa contiene il database oltre a script library/agent/form/view/
    # shared action). Elenco preso da RawDump::TOP_TAGS, ristretto ai tipi
    # con un significato immediato in una scheda riassuntiva.
    EXTRA_COMPOSITION_TAGS = %w[subform page outline imageresource javaproject databasescript].freeze

    def self.extract(paths, document_cache: DxlDocumentCache.new)
      new(document_cache: document_cache).extract(paths)
    end

    def self.extract_field_defaults(paths, document_cache: DxlDocumentCache.new)
      new(document_cache: document_cache).extract_field_defaults(paths)
    end

    def self.extract_agent_inventory(paths, document_cache: DxlDocumentCache.new)
      new(document_cache: document_cache).extract_agent_inventory(paths)
    end

    def self.extract_acl(paths, document_cache: DxlDocumentCache.new)
      new(document_cache: document_cache).extract_acl(paths)
    end

    def self.extract_field_security(paths, document_cache: DxlDocumentCache.new)
      new(document_cache: document_cache).extract_field_security(paths)
    end

    def self.extract_form_info(paths, document_cache: DxlDocumentCache.new)
      new(document_cache: document_cache).extract_form_info(paths)
    end

    def self.extract_database_info(paths, document_cache: DxlDocumentCache.new)
      new(document_cache: document_cache).extract_database_info(paths)
    end

    def self.extract_composition_counts(paths, document_cache: DxlDocumentCache.new)
      new(document_cache: document_cache).extract_composition_counts(paths)
    end

    # document_cache condivisibile tra piu' istanze/chiamate (vedi bin/
    # domino_audit_report.rb): senza, ogni metodo self.extract_xxx crea la
    # propria istanza "usa e getta" e ri-parserebbe da zero gli stessi file
    # -- coerente con com'era prima di questa cache, se non passata esplicitamente.
    def initialize(document_cache: DxlDocumentCache.new)
      @document_cache = document_cache
    end

    def extract(paths)
      Array(paths).flat_map { |path| extract_path(path) }
    end

    def extract_field_defaults(paths)
      Array(paths).flat_map { |path| extract_field_defaults_path(path) }
    end

    def extract_agent_inventory(paths)
      Array(paths).flat_map { |path| extract_agent_inventory_path(path) }
    end

    def extract_acl(paths)
      Array(paths).flat_map { |path| extract_acl_path(path) }
    end

    def extract_field_security(paths)
      Array(paths).flat_map { |path| extract_field_security_path(path) }
    end

    def extract_form_info(paths)
      Array(paths).flat_map { |path| extract_form_info_path(path) }
    end

    def extract_database_info(paths)
      Array(paths).flat_map { |path| extract_database_info_path(path) }
    end

    # Conteggio dei tag EXTRA_COMPOSITION_TAGS, sommato su tutti i file in
    # input. Restituisce un Hash {tag => conteggio} (0 se il tag non
    # compare in nessun file) -- solo un conteggio via XPath, non
    # costruisce Element (a differenza degli altri extract_*, qui non
    # serve il sorgente).
    def extract_composition_counts(paths)
      counts = EXTRA_COMPOSITION_TAGS.each_with_object({}) { |tag, h| h[tag] = 0 }
      Array(paths).each do |path|
        resolve_files(path).each do |file|
          doc = parsed_document(file)
          next unless doc

          EXTRA_COMPOSITION_TAGS.each { |tag| counts[tag] += REXML::XPath.match(doc, "//#{tag}").size }
        end
      end
      counts
    end

    private

    ACL_CAPABILITY_ATTRS = %w[
      createdocs deletedocs createpersonalagents createpersonalviews
      createsharedviews createlsjavaagents readpublicdocs writepublicdocs
    ].freeze

    # Risolve un input (file singolo o cartella) nell'elenco di file .dxl
    # da leggere -- identica in tutti i metodi extract_xxx_path, prima
    # duplicata 6 volte.
    def resolve_files(path)
      File.directory?(path) ? Dir.glob(File.join(path, "**", "*.dxl")) : [path]
    end

    # REXML::Document per il file, condiviso via document_cache -- nil se
    # il parsing e' fallito (warning gia' stampato dalla cache).
    def parsed_document(file)
      @document_cache.document_for(file)
    end

    def extract_field_security_path(path)
      resolve_files(path).flat_map { |file| extract_field_security_file(file) }
    end

    def extract_field_security_file(file)
      doc = parsed_document(file)
      return [] unless doc

      REXML::XPath.match(doc, "//form").flat_map do |form|
        form_name = form.attributes["name"] || "(senza nome)"
        REXML::XPath.match(form, ".//field").filter_map do |field|
          field_name = field.attributes["name"]
          next unless field_name

          FieldSecurity.new(
            form_name: form_name,
            field_name: field_name,
            type: field.attributes["type"] || "text",
            seal: field.attributes["seal"] == "true",
            sign: field.attributes["sign"] == "true",
            protected: field.attributes["protected"] == "true"
          )
        end
      end
    end

    def extract_database_info_path(path)
      resolve_files(path).flat_map { |file| extract_database_info_file(file) }
    end

    def extract_database_info_file(file)
      doc = parsed_document(file)
      return [] unless doc

      root = doc.root
      return [] unless root && root.name == "database"

      info = REXML::XPath.first(root, "databaseinfo")
      data_mod_el = info && REXML::XPath.first(info, "datamodified/datetime")
      design_mod_el = info && REXML::XPath.first(info, "designmodified/datetime")

      [DatabaseInfo.new(
        title: root.attributes["title"].to_s,
        path: root.attributes["path"].to_s,
        replica_id: root.attributes["replicaid"].to_s,
        ods_version: info && info.attributes["odsversion"],
        disk_space_bytes: info && info.attributes["diskspace"],
        percent_used: info && info.attributes["percentused"],
        num_documents: info && info.attributes["numberofdocuments"],
        data_modified: data_mod_el && extract_text(data_mod_el),
        design_modified: design_mod_el && extract_text(design_mod_el)
      )]
    end

    def extract_form_info_path(path)
      resolve_files(path).flat_map { |file| extract_form_info_file(file) }
    end

    def extract_form_info_file(file)
      doc = parsed_document(file)
      return [] unless doc

      REXML::XPath.match(doc, "//form").map do |form|
        FormInfo.new(
          name: form.attributes["name"] || "(senza nome)",
          anonymous: form.attributes["anonymous"] == "true"
        )
      end
    end

    def extract_agent_inventory_path(path)
      resolve_files(path).flat_map { |file| extract_agent_inventory_file(file) }
    end

    def extract_agent_inventory_file(file)
      doc = parsed_document(file)
      return [] unless doc

      REXML::XPath.match(doc, "//agent").map do |agent|
        name = agent.attributes["name"] || "(senza nome)"
        trigger = REXML::XPath.first(agent, "trigger")&.attributes&.[]("type")
        restrictions = agent.attributes["restrictions"] || "restricted"
        signed_by_el = REXML::XPath.first(agent, "wassignedby/name")
        signed_by = signed_by_el ? extract_text(signed_by_el) : nil

        AgentInfo.new(
          name: name,
          trigger: trigger,
          restrictions: restrictions,
          signed_by: signed_by,
          public_access: agent.attributes["publicaccess"],
          hide: agent.attributes["hide"],
          run_on_behalf_of: agent.attributes["runonbehalfof"],
          run_as_web_user: agent.attributes["runaswebuser"] == "true"
        )
      end
    end

    def extract_acl_path(path)
      resolve_files(path).flat_map { |file| extract_acl_file(file) }
    end

    def extract_acl_file(file)
      doc = parsed_document(file)
      return [] unless doc

      REXML::XPath.match(doc, "//acl/aclentry").map do |entry|
        AclEntry.new(
          name: entry.attributes["name"].to_s,
          level: entry.attributes["level"],
          type: entry.attributes["type"] || "unspecified",
          default: entry.attributes["default"] == "true",
          roles: REXML::XPath.match(entry, "role").map { |r| extract_text(r) },
          capabilities: ACL_CAPABILITY_ATTRS.select { |attr| entry.attributes[attr] == "true" }
        )
      end
    end

    def extract_field_defaults_path(path)
      resolve_files(path).flat_map { |file| extract_field_defaults_file(file) }
    end

    def extract_field_defaults_file(file)
      doc = parsed_document(file)
      return [] unless doc

      REXML::XPath.match(doc, "//form").flat_map do |form|
        form_name = form.attributes["name"] || "(senza nome)"
        REXML::XPath.match(form, ".//field").filter_map do |field|
          field_name = field.attributes["name"]
          next unless field_name

          # <code event='defaultvalue'> e' figlio diretto di <field> (non
          # cercato con .//, per non prendere il defaultvalue di campi
          # annidati altrove per errore).
          code = field.elements["code[@event='defaultvalue']"]
          next unless code

          FieldDefault.new(form_name: form_name, field_name: field_name, formula: extract_text(code))
        end
      end
    end

    def extract_path(path)
      resolve_files(path).flat_map { |file| extract_file(file) }
    end

    def extract_file(file)
      doc = parsed_document(file)
      return [] unless doc

      roots =
        if ELEMENT_TAGS.include?(doc.root&.name)
          [doc.root]
        else
          ELEMENT_TAGS.flat_map { |tag| REXML::XPath.match(doc, "//#{tag}") }
        end

      roots.map { |el| build_element(el) } + shared_action_elements(doc)
    end

    # Le shared action non stanno in ELEMENT_TAGS: in DXL tutte le shared
    # action di un DB sono figlie di un'unica nota <sharedactions>, non note
    # separate con un proprio `name` -- il nome utile e' quello del singolo
    # <action>, quindi vanno estratte a quel livello per avere finding
    # attribuiti alla shared action giusta invece che a "(senza nome)".
    #
    # L'attributo che identifica un <action> e' `title`, NON `name` --
    # confermato via documentazione ufficiale HCL (pagina dedicata
    # all'elemento <action>: "title -- Name assigned to the action";
    # nessun attributo `name`). Bug reale trovato su un export vero
    # (CUPv2_0.nsf): con `name` ogni singola shared action risultava
    # "(senza nome)" -- il fixture sintetico usato per validare questa
    # estrazione (examples/sample/sample_sharedaction.dxl) usava `name`
    # per errore, quindi non aveva mai esposto il problema.
    def shared_action_elements(doc)
      REXML::XPath.match(doc, "//sharedactions/action").map do |action_el|
        name = action_el.attributes["title"] || "(senza nome)"
        Element.new(name: name, kind: "sharedaction", source: source_from_code(action_el))
      end
    end

    def build_element(el)
      name = el.attributes["name"] || "(senza nome)"
      Element.new(name: name, kind: el.name, source: source_from_code(el))
    end

    def source_from_code(el)
      REXML::XPath.match(el, ".//code").map { |node| extract_text(node) }.join("\n")
    end

    def extract_text(node)
      REXML::XPath.match(node, ".//text()").map(&:value).join
    end
  end
end
