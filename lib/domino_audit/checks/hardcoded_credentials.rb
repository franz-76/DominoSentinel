# frozen_string_literal: true

require_relative "../finding"

module DominoAudit
  module Checks
    # Credenziali letterali nel codice invece che lette da Profile
    # Document/ID Vault. Solo assegnazioni a stringa letterale: `x =
    # getOraclePassword()` non genera match perche' dopo `=` non c'e' `"`.
    # Nessun \b iniziale: in questo codebase i nomi tipici sono suffissi
    # tipo "ORAPWD"/"DBPWD", non la parola isolata "pwd".
    #
    # Validato su un export reale (CUPv2.0.nsf, applicativo ospedaliero
    # sanitario): 3 dei 5 finding erano righe commentate (`'password =
    # "SANITADEMO"`), segnalate con la stessa severita' ALTA del codice
    # vivo -- fuorviante per chi consulta il report come evidenza di
    # compliance. Una riga il cui primo carattere non-spazio e' `'` e' un
    # commento a riga intera in LotusScript (inequivocabile: un'istruzione
    # non puo' iniziare con un apice non quotato) -- non copre i commenti
    # in coda a una riga di codice (es. `x = 1 ' nota`), piu' ambiguo da
    # distinguere da un apostrofo dentro una stringa senza tokenizzare
    # davvero il codice.
    module HardcodedCredentials
      PATTERN = /(password|pwd|passwd|secret|apikey|api_key|token)\s*=\s*"[^"]+"/i
      COMMENT_LINE = /\A\s*'/

      def self.run(element)
        findings = []
        element.source.each_line.with_index(1) do |line, lineno|
          next unless PATTERN.match?(line)

          commented = COMMENT_LINE.match?(line)

          findings << Finding.new(
            check: :hardcoded_credentials,
            severity: commented ? :low : :high,
            design_element: element.name,
            element_kind: element.kind,
            line: lineno,
            message: commented ? "Possibile credenziale letterale in una riga commentata (codice disattivato, non in esecuzione) -- verificare comunque se il valore e' ancora valido altrove" : "Possibile credenziale letterale nel codice invece che da Profile Document/ID Vault",
            snippet: line.strip
          )
        end
        findings
      end
    end
  end
end
