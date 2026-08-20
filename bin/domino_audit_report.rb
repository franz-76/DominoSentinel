#!/usr/bin/env ruby
# frozen_string_literal: true

# Audit statico GDPR/NIS2 del codice LotusScript (script library, agent,
# form, view -- incluse le action/pulsanti annidati) di un'applicazione
# Domino, piu' l'inventario degli agent invocabili dal menu Actions
# incrociato con l'ACL del database, a partire da un export DXL (vedi
# agents/DXLExportDesign.lss per generarlo sul server).
#
# Uso:
#   ruby bin/domino_audit_report.rb --input export.dxl [--input altro.dxl ...] \
#     [--project-name "nome applicativo"] [--output report.md]
#
# --input puo' essere un file .dxl singolo o una cartella (ricerca
# ricorsiva di *.dxl), ripetibile piu' volte.

require "optparse"
require_relative "../lib/domino_audit/dxl_extractor"
require_relative "../lib/domino_audit/checks/hardcoded_credentials"
require_relative "../lib/domino_audit/checks/sql_injection"
require_relative "../lib/domino_audit/checks/pii_in_log"
require_relative "../lib/domino_audit/checks/err_stale"
require_relative "../lib/domino_audit/checks/hardcoded_field_default"
require_relative "../lib/domino_audit/menu_agent_risk"
require_relative "../lib/domino_audit/acl_default_risk"
require_relative "../lib/domino_audit/raw_dump"
require_relative "../lib/domino_audit/report"
require "json"

CHECKS = [
  DominoAudit::Checks::HardcodedCredentials,
  DominoAudit::Checks::SqlInjection,
  DominoAudit::Checks::PiiInLog,
  DominoAudit::Checks::ErrStale
].freeze

options = { inputs: [], output: "domino-audit-report.md" }

OptionParser.new do |opts|
  opts.banner = "Uso: domino_audit_report.rb --input FILE_O_CARTELLA [opzioni]"

  opts.on("--input PATH", "File .dxl o cartella (ripetibile)") { |v| options[:inputs] << v }
  opts.on("--project-name NAME", "Nome applicativo mostrato nel report") { |v| options[:project_name] = v }
  opts.on("--output PATH", "File Markdown di output (default: domino-audit-report.md)") { |v| options[:output] = v }
  opts.on("--dump-raw PATH", "Scrive anche un dump JSON di TUTTI gli attributi DXL di agent/form/field/view/shared action/acl (non solo quelli curati nel report)") { |v| options[:dump_raw] = v }
end.parse!

if options[:inputs].empty?
  warn "[domino-audit] specificare almeno un --input"
  exit 1
end

# Cache condivisa dei REXML::Document parsati: senza, ognuna delle 6
# estrazioni sotto (piu' RawDump con --dump-raw) ri-parserebbe da zero
# ogni file .dxl in input -- costoso con REXML su export reali da decine
# di MB (vedi lib/domino_audit/dxl_document_cache.rb).
document_cache = DominoAudit::DxlDocumentCache.new

elements = DominoAudit::DxlExtractor.extract(options[:inputs], document_cache: document_cache)
field_defaults = DominoAudit::DxlExtractor.extract_field_defaults(options[:inputs], document_cache: document_cache)

if elements.empty? && field_defaults.empty?
  warn "[domino-audit] nessun elemento scriptlibrary/agent/form/view trovato negli input indicati"
  exit 1
end

findings = elements.flat_map { |el| CHECKS.flat_map { |check| check.run(el) } }
findings.concat(field_defaults.flat_map { |fd| DominoAudit::Checks::HardcodedFieldDefault.run(fd) })

agent_inventory = DominoAudit::DxlExtractor.extract_agent_inventory(options[:inputs], document_cache: document_cache)
acl_entries = DominoAudit::DxlExtractor.extract_acl(options[:inputs], document_cache: document_cache)
menu_agent_rows = DominoAudit::MenuAgentRisk.assess(agent_inventory, acl_entries)
acl_default_risk = DominoAudit::AclDefaultRisk.assess(acl_entries)
field_security = DominoAudit::DxlExtractor.extract_field_security(options[:inputs], document_cache: document_cache)
form_info = DominoAudit::DxlExtractor.extract_form_info(options[:inputs], document_cache: document_cache)
database_info = DominoAudit::DxlExtractor.extract_database_info(options[:inputs], document_cache: document_cache)
composition_counts = DominoAudit::DxlExtractor.extract_composition_counts(options[:inputs], document_cache: document_cache)

project_name = options[:project_name] || File.basename(File.expand_path(options[:inputs].first))

report = DominoAudit::Report.new(
  project_name: project_name,
  elements: elements,
  findings: findings,
  database_info: database_info,
  composition_counts: composition_counts,
  metadata: { "data" => Time.now.strftime("%Y-%m-%d %H:%M"), "input" => options[:inputs].join(", ") },
  menu_agent_rows: menu_agent_rows,
  acl_default_risk: acl_default_risk,
  acl_entries: acl_entries,
  field_security: field_security,
  form_info: form_info
)

File.write(options[:output], report.to_markdown)

if options[:dump_raw]
  raw = DominoAudit::RawDump.build(options[:inputs], document_cache: document_cache)
  File.write(options[:dump_raw], JSON.pretty_generate(raw))
  puts "[domino-audit] dump grezzo scritto in #{options[:dump_raw]} (#{raw.size} design element di primo livello)"
end

high_count = findings.count { |f| f.severity == :high }
high_risk_agents = menu_agent_rows.count { |r| r.risk == :alto }
critical_acl_default = acl_default_risk.count { |f| DominoAudit::AclDefaultRisk.critical?(f) }
puts "[domino-audit] report scritto in #{options[:output]} " \
     "(#{elements.size} design element, #{findings.size} finding, #{high_count} ALTA, " \
     "#{menu_agent_rows.size} agent da menu, #{high_risk_agents} a rischio ALTO, " \
     "#{critical_acl_default} ACL default/Anonymous con accesso)"

exit((high_count.positive? || high_risk_agents.positive? || critical_acl_default.positive?) ? 2 : 0)
