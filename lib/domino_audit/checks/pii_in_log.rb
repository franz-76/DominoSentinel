# frozen_string_literal: true

require_relative "../finding"

module DominoAudit
  module Checks
    # Chiamate di log (LibSysLog/Log Info-Debug-...) che includono nel
    # messaggio campi con dati personali invece di soli ID/riferimenti.
    # Elenco campi PII da adattare al dominio applicativo reale (qui i
    # nomi campo visti in ProtocollaEmail/SmistaPECv2/LibSalesforceOracle).
    module PiiInLog
      LOG_CALL = /(?:SysLog\w*Ctx|Log(?:Info|Debug|Warning|Error|Exception|Trace))\s*\(/i
      PII_FIELD = /\b(EMAIL|MITTENTE|DESTINATARIO|CODFISC|CODICEFISCALE|TELEFONO|CELLULARE|INDIRIZZO|NOME|COGNOME)\b/i
      # Una riga il cui primo carattere non-spazio e' `'` e' un commento a
      # riga intera in LotusScript -- vedi stessa nota in
      # hardcoded_credentials.rb (dove il problema e' stato osservato su
      # un export reale).
      COMMENT_LINE = /\A\s*'/

      def self.run(element)
        findings = []
        element.source.each_line.with_index(1) do |line, lineno|
          next unless LOG_CALL.match?(line) && PII_FIELD.match?(line)

          commented = COMMENT_LINE.match?(line)

          findings << Finding.new(
            check: :pii_in_log,
            severity: commented ? :low : :medium,
            design_element: element.name,
            element_kind: element.kind,
            line: lineno,
            message: commented ? "Chiamata di log con possibile dato personale in una riga commentata (codice disattivato)" : "Chiamata di log che sembra includere un campo con dati personali",
            snippet: line.strip
          )
        end
        findings
      end
    end
  end
end
