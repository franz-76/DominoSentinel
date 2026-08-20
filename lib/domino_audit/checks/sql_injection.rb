# frozen_string_literal: true

require_relative "../finding"

module DominoAudit
  module Checks
    # Query SQL costruite per concatenazione (`&`) con una variabile subito
    # dopo una parola chiave SQL dentro una stringa letterale -- pattern
    # tipico di query dinamiche verso Oracle in LibOracle/LibSalesforceOracle.
    # Euristica su singola riga: non copre concatenazioni spezzate su piu'
    # righe (LotusScript le supporta con `_` a fine riga).
    # Solo `"` come delimitatore: in LotusScript le stringhe sono sempre
    # tra doppi apici, gli apici singoli dentro sono letterali SQL
    # (es. `"... CODICE = '" & x`), non chiudono la stringa LotusScript.
    module SqlInjection
      PATTERN = /"(?:SELECT|INSERT|UPDATE|DELETE)\b[^"]*"\s*&\s*\w+/i
      # Una riga il cui primo carattere non-spazio e' `'` e' un commento a
      # riga intera in LotusScript -- vedi stessa nota in
      # hardcoded_credentials.rb (dove il problema e' stato osservato su
      # un export reale).
      COMMENT_LINE = /\A\s*'/

      def self.run(element)
        findings = []
        element.source.each_line.with_index(1) do |line, lineno|
          next unless PATTERN.match?(line)

          commented = COMMENT_LINE.match?(line)

          findings << Finding.new(
            check: :sql_injection,
            severity: commented ? :low : :high,
            design_element: element.name,
            element_kind: element.kind,
            line: lineno,
            message: commented ? "Possibile query SQL concatenata in una riga commentata (codice disattivato)" : "Possibile query SQL costruita per concatenazione di stringa (rischio injection)",
            snippet: line.strip
          )
        end
        findings
      end
    end
  end
end
