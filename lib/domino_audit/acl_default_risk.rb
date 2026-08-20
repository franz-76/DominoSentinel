# frozen_string_literal: true

module DominoAudit
  # Valuta se le entry ACL "senza identita' esplicita" (-Default-,
  # Anonymous) hanno accesso al database -- indipendente dagli agent
  # invocabili da menu (vedi MenuAgentRisk, che usa questi stessi due
  # concetti ma solo per stimare il rischio di un singolo agent). Qui il
  # rischio e' sul database nel suo complesso: se l'entry di default (chi
  # NON e' elencato esplicitamente nell'ACL) o Anonymous (accesso web non
  # autenticato) hanno un livello diverso da `noaccess`, chiunque non
  # nominato ha comunque accesso -- da evidenziare in modo prominente nel
  # report, non solo dentro la tabella ACL completa dove una singola riga
  # tra decine puo' passare inosservata.
  class AclDefaultRisk
    Finding = Struct.new(
      :entry_name, :present, :level, :can_modify, :capabilities, :roles,
      keyword_init: true
    )

    # Solo `noaccess` e' "nessun accesso": tutti gli altri livelli
    # (compreso `reader`, compreso `depositor` -- puo' creare documenti
    # anche se non puo' leggerli) sono comunque una forma di accesso per
    # un'identita' non nominata esplicitamente.
    MODIFY_LEVELS = %w[author editor designer manager].freeze

    def self.assess(acl_entries)
      new(acl_entries).assess
    end

    def initialize(acl_entries)
      @acl_entries = acl_entries
    end

    # Una Finding per -Default- (sempre, se l'ACL e' stata esportata: ogni
    # ACL Domino valida ha un'entry di default) e una per Anonymous (solo
    # se presente nell'export -- non tutti i database ne hanno una
    # esplicita).
    def assess
      default_entry = @acl_entries.find(&:default)
      anonymous_entry = @acl_entries.find { |e| e.name.to_s.casecmp("Anonymous").zero? }

      [
        build_finding("-Default-", default_entry),
        anonymous_entry ? build_finding("Anonymous", anonymous_entry) : nil
      ].compact
    end

    # Critico: l'entry esiste nell'export ed ha un livello diverso da
    # `noaccess` -- accesso concesso a chi non e' nominato esplicitamente.
    def self.critical?(finding)
      finding.present && finding.level.to_s != "noaccess"
    end

    private

    def build_finding(name, entry)
      return Finding.new(entry_name: name, present: false) unless entry

      Finding.new(
        entry_name: name,
        present: true,
        level: entry.level,
        can_modify: MODIFY_LEVELS.include?(entry.level.to_s),
        capabilities: Array(entry.capabilities),
        roles: Array(entry.roles)
      )
    end
  end
end
