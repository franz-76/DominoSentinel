# frozen_string_literal: true

module DominoAudit
  Finding = Struct.new(
    :check,          # simbolo del controllo, es. :hardcoded_credentials
    :severity,        # :high | :medium
    :design_element,  # nome della script library/agent (dall'attributo `name` DXL)
    :element_kind,    # "scriptlibrary" | "agent"
    :line,            # numero di riga nel sorgente ricostruito per l'elemento (best-effort)
    :message,
    :snippet,
    keyword_init: true
  )
end
