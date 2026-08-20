# frozen_string_literal: true

require_relative "../finding"

module DominoAudit
  module Checks
    # Blocchi `On Error Resume Next` che contengono operazioni note per
    # fallire silenziosamente (MkDir/Kill/RmDir/CDbl/GetDocumentByUNID/New
    # LCConnection) senza un `Err = 0` esplicito da nessuna parte nel
    # blocco. Vedi feedback_lotusscript_err_stale in memoria: On Error
    # GoTo/GoTo 0 NON azzerano Err.
    #
    # Euristica per blocchi (non per singola riga): non verifica l'ordine
    # esatto reset/chiamata, solo la compresenza. Falsi negativi possibili
    # se `Err = 0` c'e' ma nel punto sbagliato del blocco -- da rivedere
    # comunque a mano, qui l'obiettivo e' trovare i blocchi senza ALCUN
    # reset, i piu' pericolosi.
    module ErrStale
      RISKY_CALL = /\b(MkDir|Kill|RmDir|CDbl|GetDocumentByUNID|New\s+LCConnection)\b/i
      RESUME_NEXT = /On\s+Error\s+Resume\s+Next/i
      ERROR_BOUNDARY = /On\s+Error\b/i
      ERR_RESET = /\bErr\s*=\s*0\b/

      def self.run(element)
        lines = element.source.each_line.to_a
        findings = []
        block_start = nil

        lines.each_with_index do |line, idx|
          if RESUME_NEXT.match?(line)
            block_start = idx
            next
          end

          next unless block_start

          if ERROR_BOUNDARY.match?(line) && !RESUME_NEXT.match?(line)
            findings.concat(check_block(element, lines, block_start, idx))
            block_start = nil
          end
        end

        findings.concat(check_block(element, lines, block_start, lines.size - 1)) if block_start

        findings
      end

      def self.check_block(element, lines, from, to)
        block = lines[from..to]
        return [] unless block.any? { |l| RISKY_CALL.match?(l) }
        return [] if block.any? { |l| ERR_RESET.match?(l) }

        [Finding.new(
          check: :err_stale,
          severity: :medium,
          design_element: element.name,
          element_kind: element.kind,
          line: from + 1,
          message: "Blocco On Error Resume Next con operazione fallibile e nessun `Err = 0` esplicito nel blocco: verificare manualmente",
          snippet: block.find { |l| RISKY_CALL.match?(l) }.to_s.strip
        )]
      end
      private_class_method :check_block
    end
  end
end
