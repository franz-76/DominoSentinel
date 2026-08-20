# frozen_string_literal: true

require_relative "../finding"

module DominoAudit
  module Checks
    # Valore di default di un campo Form che e' una stringa letterale bare
    # (non un @Formula), su un campo dal nome che fa pensare a un segreto.
    # Diverso da HardcodedCredentials: qui il "nome variabile" e' l'attributo
    # `name` del campo DXL, non testo nel corpo del codice -- richiede
    # DxlExtractor::FieldDefault (name+formula separati), non un Element.
    module HardcodedFieldDefault
      SUSPICIOUS_FIELD = /(password|pwd|passwd|secret|apikey|api_key|token)/i
      BARE_LITERAL = /\A\s*"[^"]*"\s*\z/

      def self.run(field_default)
        return [] unless SUSPICIOUS_FIELD.match?(field_default.field_name)

        formula = field_default.formula.to_s
        return [] unless BARE_LITERAL.match?(formula)
        return [] if formula.strip == '""'

        [Finding.new(
          check: :hardcoded_field_default,
          severity: :high,
          design_element: "#{field_default.form_name} / #{field_default.field_name}",
          element_kind: "form-field",
          line: nil,
          message: "Valore di default del campo e' una stringa letterale bare (non @Formula) su un nome campo sospetto",
          snippet: formula.strip
        )]
      end
    end
  end
end
