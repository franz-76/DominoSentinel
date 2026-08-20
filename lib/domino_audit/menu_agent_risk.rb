# frozen_string_literal: true

module DominoAudit
  # Incrocia l'inventario agent (trigger/restrictions/firmatario) con l'ACL
  # del database per stimare chi puo' eseguire un agent invocabile dal menu
  # Actions del client. Diverso dai check in checks/: non lavora sul codice
  # ma su metadati DXL (attributi di <agent> e <acl>), e produce righe di
  # un inventario, non finding puntuali su una riga di sorgente.
  #
  # Limite dichiarato: "chi puo' eseguirlo" qui si ferma a "chi ha accesso
  # al database secondo l'ACL esportata". NON copre: la lista server
  # "Esegui agent con restrizioni/non firmati" (documento server, non nel
  # DXL del database), e l'Execution Control List (ECL) del singolo client
  # che decide se fidarsi del firmatario per le operazioni riservate --
  # entrambe fuori dalla portata di un export DXL lato database.
  class MenuAgentRisk
    Row = Struct.new(
      :name, :trigger, :restrictions, :signed_by, :risk,
      :acl_default_level, :anonymous_level,
      :run_on_behalf_of, :run_as_web_user,
      keyword_init: true
    )

    MENU_TRIGGERS = %w[actionsmenu agentlist].freeze
    ELEVATED_RESTRICTIONS = %w[unrestricted fulladminunrestricted].freeze
    NO_ACCESS_LEVELS = %w[noaccess].freeze

    def self.assess(agents, acl_entries)
      new(agents, acl_entries).assess
    end

    def initialize(agents, acl_entries)
      @agents = agents
      @acl_entries = acl_entries
      @default_entry = acl_entries.find(&:default)
      @anonymous_entry = acl_entries.find { |e| e.name.to_s.casecmp("Anonymous").zero? }
    end

    def assess
      @agents.select { |a| MENU_TRIGGERS.include?(a.trigger) }.map { |a| assess_agent(a) }
    end

    private

    def assess_agent(agent)
      Row.new(
        name: agent.name,
        trigger: agent.trigger,
        restrictions: agent.restrictions,
        signed_by: agent.signed_by,
        risk: risk_for(agent),
        acl_default_level: @default_entry&.level,
        anonymous_level: @anonymous_entry&.level,
        run_on_behalf_of: agent.run_on_behalf_of,
        run_as_web_user: agent.run_as_web_user
      )
    end

    def risk_for(agent)
      return :basso unless ELEVATED_RESTRICTIONS.include?(agent.restrictions)
      return :sconosciuto if @acl_entries.empty?

      open_to_unlisted? ? :alto : :medio
    end

    # "Aperto a chi non e' elencato esplicitamente": l'entry di default
    # dell'ACL (chi non e' altrimenti nominato) o l'entry Anonymous (accesso
    # web non autenticato) hanno un livello diverso da noaccess.
    def open_to_unlisted?
      [@default_entry, @anonymous_entry].compact.any? do |entry|
        entry.level && !NO_ACCESS_LEVELS.include?(entry.level.downcase)
      end
    end
  end
end
