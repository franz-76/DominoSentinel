# frozen_string_literal: true

require "rexml/document"
require_relative "dxl_document_cache"

module DominoAudit
  # Dump grezzo di TUTTI gli attributi XML dei design element esportabili
  # (agent, form+field, view, shared action, acl+aclentry+role, e da
  # quando l'agent usa SelectAllDesignElements anche subform/page/frameset/
  # folder/navigator/imageresource/databasescript/outline/javaproject/
  # servlet/javaapplet/sharedfield/help*), senza curare quali siano
  # "importanti" -- a differenza di DxlExtractor, che estrae solo i campi
  # verificati e documentati per i check/report attuali.
  #
  # Elenco top-level confermato via documentazione HCL (pagina indice del
  # Domino DTD), non per singola verifica di ognuno: possibile che alcuni
  # tag qui sotto non siano effettivamente popolati dall'export in uso
  # (es. "stylesheet resource" non risulta un tag DXL top-level distinto
  # nella pagina consultata, quindi non incluso) -- un tag assente nel DXL
  # semplicemente non produce risultati, senza errore.
  #
  # Serve a non dover rifare un export dal server ogni volta che emerge una
  # nuova domanda su un attributo DXL non ancora curato: si interroga questo
  # dump (jq, Ruby) invece di tornare a chiedere un nuovo export. Non e'
  # pensato per finire nel report Markdown -- troppo rumore, troppi
  # attributi senza un significato di sicurezza noto -- output JSON separato
  # via --dump-raw.
  class RawDump
    TOP_TAGS = %w[
      agent scriptlibrary form view sharedactions acl
      subform page frameset folder navigator imageresource databasescript
      outline javaproject servlet javaapplet sharedfield
      helpaboutdocument helpusingdocument profiledocument
    ].freeze
    NESTED_TAGS = {
      "form" => %w[field action],
      "view" => %w[action],
      "sharedactions" => %w[action],
      "acl" => %w[role aclentry],
      "aclentry" => %w[role]
    }.freeze

    def self.build(paths, document_cache: DxlDocumentCache.new)
      new(document_cache: document_cache).build(paths)
    end

    # document_cache condivisibile con DxlExtractor (vedi bin/
    # domino_audit_report.rb): senza, questo dump ri-parserebbe da zero gli
    # stessi file DXL gia' letti per il report Markdown.
    def initialize(document_cache: DxlDocumentCache.new)
      @document_cache = document_cache
    end

    def build(paths)
      Array(paths).flat_map { |path| build_path(path) }
    end

    private

    def build_path(path)
      files = File.directory?(path) ? Dir.glob(File.join(path, "**", "*.dxl")) : [path]
      files.flat_map { |file| build_file(file) }
    end

    def build_file(file)
      doc = @document_cache.document_for(file)
      return [] unless doc

      TOP_TAGS.flat_map { |tag| REXML::XPath.match(doc, "//#{tag}").map { |el| node_to_hash(el, tag) } }
    end

    def node_to_hash(el, tag)
      hash = { "tag" => tag, "attributes" => attributes_of(el) }

      direct_text = direct_text_of(el)
      hash["text"] = direct_text unless direct_text.empty?

      children_tags = NESTED_TAGS[tag]
      if children_tags
        children = children_tags.flat_map { |ctag| REXML::XPath.match(el, ctag).map { |child| node_to_hash(child, ctag) } }
        hash["children"] = children unless children.empty?
      end

      hash
    end

    def attributes_of(el)
      el.attributes.each_attribute.each_with_object({}) { |a, h| h[a.name] = a.value }
    end

    # Testo diretto dell'elemento (non dei discendenti): serve per tag come
    # <role>, che sono #PCDATA puro senza attributi (il nome del ruolo e'
    # il testo, non un attributo).
    def direct_text_of(el)
      el.texts.map(&:value).join.strip
    end
  end
end
