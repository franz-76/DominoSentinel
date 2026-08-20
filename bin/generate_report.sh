#!/usr/bin/env bash
# Wrapper attorno a domino_audit_report.rb: genera il report Markdown di
# audit a partire da UN file DXL, con un nome derivato automaticamente
# dal file (invece di dover passare --project-name/--output a mano ogni
# volta), piu' un file di metadati YAML opzionale per SAN_md2pdf.
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" &>/dev/null && pwd)"
RUBY_TOOL="$SCRIPT_DIR/domino_audit_report.rb"

usage() {
    cat <<'EOF'
Uso: generate_report.sh <file.dxl> [opzioni]

Genera il report Markdown di audit domino-audit a partire da UN export DXL
(vedi agents/DXLExportDesign.lss o DXLExportAllDatabases.lss per generarlo).

Il nome del report -- usato sia come --project-name (titolo nel report)
sia come base del nome dei file generati -- e' il nome del file DXL SENZA
il timestamp appeso da DXLExportAllDatabases.lss (formato
"<nome>_<yyyymmdd>_<hhnnss>.dxl", es. "CUPv2_0_nsf_20260819_110154.dxl"
-> "CUPv2_0_nsf"). Se il file non ha quel formato (es. l'export di
DXLExportDesign.lss, senza timestamp), viene usato il nome senza
estensione cosi' com'e'.

Opzioni:
  -o, --output-dir DIR    Cartella di output (default: directory corrente)
  -n, --output-name NAME  Nome base (senza estensione) dei file generati --
                           sovrascrive il nome derivato dal file DXL.
                           Usato sia per il .md sia (con -y) per il .yaml,
                           cosi' restano una coppia pronta per
                           SAN_md2pdf/scripts/md2pdf.sh <name>.md <name>.yaml
  -y, --yaml               Genera anche <name>.yaml con i metadati per
                           SAN_md2pdf (schema di SAN_md2pdf/metadata/
                           metadata-esempio.yaml) -- alcuni campi (head,
                           doc-code, author, team) restano placeholder da
                           completare a mano, altri (source-file, date,
                           abstract, subhead) sono precompilati da quanto
                           si ricava dal DXL stesso.
  -h, --help                Mostra questo aiuto

Esempio:
  generate_report.sh CUPv2_0_nsf_20260819_110154.dxl -o report/ -y
EOF
}

output_dir="."
output_name=""
make_yaml=0
dxl_file=""

while [ $# -gt 0 ]; do
    case "$1" in
        -o|--output-dir)
            output_dir="${2:?"$1 richiede un valore"}"
            shift 2
            ;;
        -n|--output-name)
            output_name="${2:?"$1 richiede un valore"}"
            shift 2
            ;;
        -y|--yaml)
            make_yaml=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        --)
            shift
            ;;
        -*)
            echo "[generate_report] opzione sconosciuta: $1" >&2
            usage >&2
            exit 1
            ;;
        *)
            if [ -n "$dxl_file" ]; then
                echo "[generate_report] un solo file DXL alla volta (gia' passato: $dxl_file)" >&2
                exit 1
            fi
            dxl_file="$1"
            shift
            ;;
    esac
done

if [ -z "$dxl_file" ]; then
    echo "[generate_report] manca il file .dxl" >&2
    usage >&2
    exit 1
fi

if [ ! -f "$dxl_file" ]; then
    echo "[generate_report] file non trovato: $dxl_file" >&2
    exit 1
fi

# Nome del report = nome del file DXL senza timestamp. Il timestamp e'
# sempre "_<8 cifre>_<6 cifre>" subito prima di ".dxl" (formato scritto da
# DXLExportAllDatabases.lss: Format$(Now, "yyyymmdd_hhnnss")) -- se il
# file non lo ha (es. export di DXLExportDesign.lss), resta il nome cosi'
# com'e', solo senza estensione.
dxl_basename="$(basename -- "$dxl_file")"
base_noext="${dxl_basename%.dxl}"
if [[ "$base_noext" =~ ^(.+)_[0-9]{8}_[0-9]{6}$ ]]; then
    report_name="${BASH_REMATCH[1]}"
else
    report_name="$base_noext"
fi

name="${output_name:-$report_name}"

mkdir -p -- "$output_dir"
md_path="$output_dir/$name.md"

echo "[generate_report] input: $dxl_file"
echo "[generate_report] nome report: $report_name"
echo "[generate_report] output: $md_path"

# La riga con "|| report_exit=$?" e' voluta, non un dimenticato -- il tool
# Ruby esce con 2 quando trova finding (non un errore, un segnale utile a
# valle, es. in CI): sotto "set -e" un "ruby ...; report_exit=$?" semplice
# farebbe terminare lo script PRIMA di poter leggere $?, perche' il
# comando fallito non e' dentro un if/&&/||.
report_exit=0
ruby "$RUBY_TOOL" --input "$dxl_file" --project-name "$report_name" --output "$md_path" || report_exit=$?

if [ "$make_yaml" -eq 1 ]; then
    yaml_path="$output_dir/$name.yaml"

    # Titolo/percorso del database, se ricavabili dal DXL (attributi
    # dell'elemento <database> radice, sempre nelle prime righe del file
    # -- da qui "head -c 4000", non serve leggere tutto il file per
    # questo). Assenti/vuoti su alcuni export (es. DB di test senza title
    # impostato): fallback al nome del report.
    # "tr '\n' ' '" prima del grep: il tag <database ...> nei DXL reali e'
    # spezzato su piu' righe fisiche (attributi come title=/path= spesso
    # sulla seconda/terza riga) -- grep -P lavora riga per riga di
    # default, quindi senza appiattire i newline non troverebbe nulla
    # oltre la prima riga del tag.
    db_head="$(head -c 4000 -- "$dxl_file" | tr '\n' ' ' | grep -oP "(?<=<database)[^>]*" | head -1 || true)"
    db_title="$(grep -oP "(?<=title=')[^']*" <<< "$db_head" || true)"
    db_path="$(grep -oP "(?<=path=')[^']*" <<< "$db_head" || true)"
    [ -n "$db_title" ] || db_title="$report_name"

    today_iso="$(date +%Y-%m-%d)"
    today_it_dmy="$(date +%d/%m/%Y)"
    # Data in italiano senza dipendere da locale it_IT installato sul
    # sistema (vedi altri metadata/*.yaml del progetto SAN_md2pdf, che
    # usano questo formato in copertina).
    it_months=(gennaio febbraio marzo aprile maggio giugno luglio agosto settembre ottobre novembre dicembre)
    day="$(date +%-d)"
    month_idx="$((10#$(date +%m) - 1))"
    year="$(date +%Y)"
    today_it_long="$day ${it_months[$month_idx]} $year"

    source_ref="$dxl_basename"
    [ -z "$db_path" ] || source_ref="$db_path ($dxl_basename)"

    cat > "$yaml_path" <<EOF
---
# Metadati per SAN_md2pdf (vedi SAN_md2pdf/README.md) -- generati da
# generate_report.sh a partire da $dxl_basename il $today_iso.
# Campi con placeholder (<...>) o vuoti vanno completati a mano prima
# della conversione in PDF.

doc-type: "Audit tecnico GDPR/NIS2"
doc-code: ""
revision: "1.0"
author: ""
date: "$today_it_long"
validated-by: ""
validated-date: ""
source-file: "$name.md"

overline: "AUDIT STATICO DEL CODICE"
head: "<CLIENTE>"
subhead: "$db_title"

confidential: true
# classification: "USO INTERNO"  # facoltativo: dicitura in grassetto rosso, evidente su
                                  # ogni pagina (header + copertina). Per documenti ad uso
                                  # interno o particolarmente riservati (es. "SECRET-RISERVATO").
# watermark: "BOZZA"             # facoltativo: filigrana diagonale grigio chiaro sullo sfondo
                                  # di ogni pagina (copertina inclusa). Es. "BOZZA", "NON DEFINITIVO".

abstract: |
  Audit statico del codice (LotusScript/Java) e della configurazione di
  sicurezza (ACL, sicurezza documenti, agent invocabili dal menu Actions)
  del database Domino $source_ref, generato automaticamente da
  domino-audit a partire dall'export DXL del design (mai i documenti
  dati reali). Evidenza tecnica per GDPR (artt. 5, 25, 32) e NIS2
  (art. 21(2)) -- non sostituisce una code review manuale ne' una
  valutazione di configurazione server.

team:
  - name: ""
    company: "S.A.N. S.r.l."
    role: ""

revisions:
  - rev: "1.0"
    date: "$today_it_dmy"
    notes: "Prima redazione (generata automaticamente)"

toc: true
lot: true
lof: true
---
EOF
    echo "[generate_report] metadati YAML: $yaml_path (da completare a mano -- vedi placeholder)"
fi

exit "$report_exit"
