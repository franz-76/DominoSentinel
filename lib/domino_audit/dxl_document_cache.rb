# frozen_string_literal: true

require "rexml/document"

module DominoAudit
  # Cache dei REXML::Document parsati, condivisa tra DxlExtractor e RawDump
  # nella stessa esecuzione CLI: senza, ogni file .dxl in input veniva
  # riletto e ri-parsato da zero una volta per ciascuna delle 6 estrazioni
  # di DxlExtractor piu' una per RawDump (7 parse completi dello stesso
  # file per un report con --dump-raw). Costoso con REXML (DOM in memoria,
  # puro Ruby) su export reali da decine di MB -- validato su un export
  # reale da 13MB, ~3 minuti per il solo primo extract, quindi ~7x quel
  # tempo prima di questa cache. Con la cache, ogni file viene parsato una
  # sola volta per l'intera esecuzione.
  class DxlDocumentCache
    def initialize
      @cache = {}
    end

    # REXML::Document per il file, o nil se il parsing e' fallito (in tal
    # caso il warning viene stampato una sola volta, non una volta per
    # ciascuna estrazione che tenta di leggere lo stesso file).
    def document_for(file)
      @cache.fetch(file) { @cache[file] = parse(file) }
    end

    private

    def parse(file)
      REXML::Document.new(File.read(file, encoding: "UTF-8"))
    rescue REXML::ParseException => e
      warn "[domino-audit] impossibile leggere #{file}: #{e.message}"
      nil
    end
  end
end
