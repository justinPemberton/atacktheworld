#!/bin/bash

set -uo pipefail

if [[ $# -ne 1 ]]; then
    echo "Usage: $0 <output_dir>" >&2
    exit 1
fi

OUTPUT_DIR="$1"
SUMMARY_FILE="${OUTPUT_DIR}/intel_summary.txt"
LISTS_DIR="${OUTPUT_DIR}/lists"
COMBINED_TSV="${OUTPUT_DIR}/intel_indicators.tsv"
COUNTS_TSV="${OUTPUT_DIR}/intel_counts.tsv"

if [[ ! -d "$OUTPUT_DIR" ]]; then
    echo "Output directory not found: $OUTPUT_DIR" >&2
    exit 1
fi

mkdir -p "$LISTS_DIR"
: > "$SUMMARY_FILE"
: > "$COMBINED_TSV"
: > "$COUNTS_TSV"

print_section() {
    printf '\n==== %s ====\n' "$1" >> "$SUMMARY_FILE"
}

clean_stream() {
    sed 's/\r$//' | sed 's/^[[:space:]]*//; s/[[:space:]]*$//' | sed '/^$/d'
}

strip_ansi() {
    sed -E $'s/\x1B\\[[0-9;?]*[ -/]*[@-~]//g'
}

register_list() {
    local label="$1"
    local filename="$2"
    local outfile="${LISTS_DIR}/${filename}"
    local count
    local value

    cat | clean_stream | sort -u > "$outfile"
    count="$(awk 'END { print NR + 0 }' "$outfile")"
    printf '%s\t%s\n' "$label" "$count" >> "$COUNTS_TSV"

    while IFS= read -r value; do
        printf '%s\t%s\n' "$label" "$value" >> "$COMBINED_TSV"
    done < "$outfile"
}

add_list_to_summary() {
    local label="$1"
    local filename="$2"
    local outfile="${LISTS_DIR}/${filename}"
    local count

    count="$(awk 'END { print NR + 0 }' "$outfile" 2>/dev/null)"
    printf '%s (%s): %s\n' "$label" "$count" "$outfile" >> "$SUMMARY_FILE"
}

summarize_file_block() {
    local title="$1"
    local glob="$2"
    local mode="$3"
    local found=0
    local file

    print_section "$title"
    shopt -s nullglob
    for file in "$OUTPUT_DIR"/$glob; do
        found=1
        printf '[%s]\n' "$(basename "$file")" >> "$SUMMARY_FILE"
        case "$mode" in
            nmap)
                grep -E 'Nmap scan report|Host is up|open|filtered|closed|Service Info|OS details|Running:' "$file" >> "$SUMMARY_FILE" 2>/dev/null || true
                ;;
            dig)
                sed '/^$/d' "$file" | head -n 20 >> "$SUMMARY_FILE"
                ;;
            whois)
                grep -iE 'domain name:|netname:|orgname:|organization:|org-name:|country:|origin(as)?:|descr:|owner:|role:|person:|registrar:|name server:' "$file" >> "$SUMMARY_FILE" 2>/dev/null || true
                ;;
            harvester)
                grep -iE 'hosts found:|ips found:|interesting urls|emails found:|users found:|hostnames found:|shodan|crtsh|^\[\*\]|^\[\+\]' "$file" >> "$SUMMARY_FILE" 2>/dev/null || true
                ;;
            spiderfoot)
                grep -iE '"type"|"data"|"source"|"module"|"event"' "$file" | head -n 40 >> "$SUMMARY_FILE" 2>/dev/null || true
                ;;
            sherlock)
                strip_ansi < "$file" | grep -E '^\[\*\] Checking username|^\[\+\]|^\[\*\] Search completed' | head -n 80 >> "$SUMMARY_FILE" 2>/dev/null || true
                ;;
            maigret)
                strip_ansi < "$file" | sed '/^$/d' | head -n 120 >> "$SUMMARY_FILE" 2>/dev/null || true
                ;;
            holehe)
                strip_ansi < "$file" | grep -E '^\*+|^[[:space:]]*[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+|^\[[+x-]\]|websites checked' | head -n 120 >> "$SUMMARY_FILE" 2>/dev/null || true
                ;;
            sylva)
                strip_ansi < "$file" | grep -E 'Failed to start proxy service|Found [0-9]+ via|^\[Branch\]|^[[:space:]]*query[[:space:]]+source_name|^\[[0-9]+ rows x [0-9]+ columns\]' | head -n 120 >> "$SUMMARY_FILE" 2>/dev/null || true
                ;;
            subfinder)
                strip_ansi < "$file" | sed '/^$/d' | head -n 120 >> "$SUMMARY_FILE" 2>/dev/null || true
                ;;
            amass)
                strip_ansi < "$file" | sed '/^$/d' | head -n 120 >> "$SUMMARY_FILE" 2>/dev/null || true
                ;;
            numspy)
                if grep -q '"numspy_status"' "$file" 2>/dev/null; then
                    strip_ansi < "$file" | grep -E '"(carrier|e164|input|international|location|lookup_url|normalized_digits|number_type|numspy_error|numspy_output|numspy_status|phone_region_hint|possible|region_code|timezones|valid)"' >> "$SUMMARY_FILE" 2>/dev/null || true
                else
                    strip_ansi < "$file" | tail -n 40 >> "$SUMMARY_FILE" 2>/dev/null || true
                fi
                ;;
            web)
                grep -iE 'URL:|HTTP/[0-9.]+|server:|location:|content-type:|title|No HTML title found' "$file" >> "$SUMMARY_FILE" 2>/dev/null || true
                ;;
            metasploit)
                grep -iE 'Metasploit search query:|Matching Modules|No results from search|exploit/|auxiliary/|post/|payload/' "$file" >> "$SUMMARY_FILE" 2>/dev/null || true
                ;;
            osm)
                sed '/^$/d' "$file" | head -n 20 >> "$SUMMARY_FILE"
                ;;
            *)
                sed '/^$/d' "$file" | head -n 20 >> "$SUMMARY_FILE"
                ;;
        esac
        printf '\n' >> "$SUMMARY_FILE"
    done
    shopt -u nullglob

    if (( found == 0 )); then
        printf 'No files matched %s\n' "$glob" >> "$SUMMARY_FILE"
    fi
}

count_matching_files() {
    find "$OUTPUT_DIR" -maxdepth 1 "$@" | wc -l | awk '{print $1}'
}


extract_selected_matches() {
    local pattern="$1"
    shift
    find "$OUTPUT_DIR" -maxdepth 1 \( "$@" \) -exec cat {} + 2>/dev/null | strip_ansi | sed 's/%[0-9A-Fa-f][0-9A-Fa-f]//g' | grep -oE "$pattern" || true
}

write_pattern_list() {
    local label="$1"
    local filename="$2"
    local pattern="$3"
    local mode="${4:-raw}"

    if [[ "$mode" == "lower" ]]; then
        grep -RhoE "$pattern" "$OUTPUT_DIR" 2>/dev/null | tr '[:upper:]' '[:lower:]' | sed 's/\.$//' | register_list "$label" "$filename"
    elif [[ "$mode" == "upper" ]]; then
        grep -RhoE "$pattern" "$OUTPUT_DIR" 2>/dev/null | tr '[:lower:]' '[:upper:]' | register_list "$label" "$filename"
    else
        grep -RhoE "$pattern" "$OUTPUT_DIR" 2>/dev/null | register_list "$label" "$filename"
    fi
}

write_derived_lists() {
    shopt -s nullglob

    {
        for file in "$OUTPUT_DIR"/webprobe_*.log; do
            awk '/--- TITLE ---/{getline; print}' "$file"
        done
    } | sed '/^No HTML title found$/d' | register_list "web_titles" "web_titles.txt"

    {
        for file in "$OUTPUT_DIR"/webprobe_*.log; do
            grep -iE '^server:' "$file" 2>/dev/null | sed 's/^[Ss]erver:[[:space:]]*//'
        done
    } | register_list "http_servers" "http_servers.txt"

    {
        for file in "$OUTPUT_DIR"/webprobe_*.log; do
            grep -iE '^location:' "$file" 2>/dev/null | sed 's/^[Ll]ocation:[[:space:]]*//'
        done
    } | register_list "redirect_locations" "redirect_locations.txt"

    {
        for file in "$OUTPUT_DIR"/nmap_*.log; do
            grep -E '^[0-9]+/(tcp|udp)[[:space:]]+open' "$file" 2>/dev/null | awk '{print $1}'
        done
    } | register_list "open_ports" "open_ports.txt"

    {
        for file in "$OUTPUT_DIR"/dig_NS_*.log; do
            cat "$file"
        done
        for file in "$OUTPUT_DIR"/whois_*.log; do
            grep -iE 'name server:' "$file" 2>/dev/null | sed 's/.*[Nn]ame [Ss]erver:[[:space:]]*//'
        done
    } | tr '[:upper:]' '[:lower:]' | sed 's/\.$//' | register_list "nameservers" "nameservers.txt"

    {
        for file in "$OUTPUT_DIR"/whois_*.log; do
            grep -iE 'registrar:' "$file" 2>/dev/null | sed 's/.*[Rr]egistrar:[[:space:]]*//'
        done
    } | register_list "registrars" "registrars.txt"

    {
        for file in "$OUTPUT_DIR"/whois_*.log; do
            grep -iE 'orgname:|organization:|org-name:|owner:' "$file" 2>/dev/null | sed 's/^[^:]*:[[:space:]]*//'
        done
    } | register_list "organizations" "organizations.txt"

    {
        for file in "$OUTPUT_DIR"/sherlock_*.log; do
            strip_ansi < "$file" | grep -oE 'https?://[^[:space:]]+'
        done
    } | register_list "sherlock_profiles" "sherlock_profiles.txt"

    {
        for file in "$OUTPUT_DIR"/maigret_*.log; do
            strip_ansi < "$file" | grep -oE 'https?://[^"[:space:]]+'
        done
    } | register_list "maigret_profiles" "maigret_profiles.txt"

    {
        for file in "$OUTPUT_DIR"/holehe_*.log; do
            strip_ansi < "$file" | sed -nE 's/^\[[+x]\][[:space:]]*([A-Za-z0-9.-]+)$/\1/p'
        done
    } | register_list "holehe_positive_sites" "holehe_positive_sites.txt"

    {
        for file in "$OUTPUT_DIR"/sylva_*.log; do
            strip_ansi < "$file" | sed -n 's/^\[Branch\][[:space:]]*//p'
        done
    } | register_list "sylva_branches" "sylva_branches.txt"

    {
        for file in "$OUTPUT_DIR"/sylva_*.log; do
            strip_ansi < "$file" | sed -n 's/^.*Found \([0-9][0-9]* via [^[:space:]]\+\).*$/\1/p'
        done
    } | register_list "sylva_sources" "sylva_sources.txt"

    {
        for file in "$OUTPUT_DIR"/subfinder_*.log; do
            strip_ansi < "$file"
        done
    } | register_list "subfinder_hosts" "subfinder_hosts.txt"

    {
        for file in "$OUTPUT_DIR"/amass_*.log; do
            strip_ansi < "$file" | grep -oiE '([A-Za-z0-9_-]+\.)+[A-Za-z]{2,}'
        done
    } | register_list "amass_hosts" "amass_hosts.txt"

    {
        for file in "$OUTPUT_DIR"/numspy_*.log; do
            strip_ansi < "$file" | sed -n 's/^.*"region_code":[[:space:]]*"\([^"]*\)".*$/\1/p'
        done
    } | register_list "numspy_regions" "numspy_regions.txt"

    {
        for file in "$OUTPUT_DIR"/numspy_*.log; do
            strip_ansi < "$file" | sed -n 's/^.*"numspy_status":[[:space:]]*"\([^"]*\)".*$/\1/p'
        done
    } | register_list "numspy_status" "numspy_status.txt"

    {
        for file in "$OUTPUT_DIR"/metasploit_search_*.log; do
            strip_ansi < "$file" | sed -n 's/^Metasploit search query:[[:space:]]*//p'
        done
    } | register_list "metasploit_queries" "metasploit_queries.txt"

    shopt -u nullglob
}

printf 'Intel Summary\n' >> "$SUMMARY_FILE"
printf 'Generated: %s\n' "$(date -Is)" >> "$SUMMARY_FILE"
printf 'Source directory: %s\n' "$OUTPUT_DIR" >> "$SUMMARY_FILE"

print_section "COUNTS"
printf 'SpiderFoot logs: %s\n' "$(count_matching_files -name 'spiderfoot_*.log')" >> "$SUMMARY_FILE"
printf 'nmap logs: %s\n' "$(count_matching_files -name 'nmap_*.log')" >> "$SUMMARY_FILE"
printf 'dig logs: %s\n' "$(count_matching_files -name 'dig_*.log')" >> "$SUMMARY_FILE"
printf 'whois logs: %s\n' "$(count_matching_files -name 'whois_*.log')" >> "$SUMMARY_FILE"
printf 'theHarvester logs: %s\n' "$(count_matching_files -name 'theharvester_*.log')" >> "$SUMMARY_FILE"
printf 'Sherlock logs: %s\n' "$(count_matching_files -name 'sherlock_*.log')" >> "$SUMMARY_FILE"
printf 'Maigret logs: %s\n' "$(count_matching_files -name 'maigret_*.log')" >> "$SUMMARY_FILE"
printf 'Holehe logs: %s\n' "$(count_matching_files -name 'holehe_*.log')" >> "$SUMMARY_FILE"
printf 'Sylva logs: %s\n' "$(count_matching_files -name 'sylva_*.log')" >> "$SUMMARY_FILE"
printf 'Subfinder logs: %s\n' "$(count_matching_files -name 'subfinder_*.log')" >> "$SUMMARY_FILE"
printf 'Amass logs: %s\n' "$(count_matching_files -name 'amass_*.log')" >> "$SUMMARY_FILE"
printf 'NumSpy logs: %s\n' "$(count_matching_files -name 'numspy_*.log')" >> "$SUMMARY_FILE"
printf 'Metasploit search logs: %s\n' "$(count_matching_files -name 'metasploit_search_*.log')" >> "$SUMMARY_FILE"
printf 'OSM files: %s\n' "$(count_matching_files \( -name 'osm_*.json' -o -name 'osm_*_summary.json' \))" >> "$SUMMARY_FILE"
printf 'web probe logs: %s\n' "$(count_matching_files -name 'webprobe_*.log')" >> "$SUMMARY_FILE"

{
    find "$OUTPUT_DIR" -maxdepth 1 \( -name 'whois_domain_*.log' -o -name 'theharvester_*.log' -o -name 'dig_*.log' -o -name 'webprobe_*.log' \) -printf '%f
' 2>/dev/null         | sed -E 's/^whois_domain_//; s/^theharvester_[^_]+_//; s/^dig_[^_]+_//; s/^webprobe_[^_]+_//; s/\.log$//'
    extract_selected_matches '([A-Za-z0-9-]+\.)+[A-Za-z]{2,}' -name 'dig_*.log' -o -name 'whois_*.log' -o -name 'theharvester_*.log' -o -name 'webprobe_*.log' -o -name 'sherlock_*.log' -o -name 'maigret_*.log' -o -name 'sylva_*.log' -o -name 'subfinder_*.log' -o -name 'amass_*.log'
} | tr '[:upper:]' '[:lower:]' | sed 's/\.$//' | register_list "domains" "domains.txt"

{
    extract_selected_matches '[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}' -name 'theharvester_*.log' -o -name 'spiderfoot_*.log' -o -name 'sylva_*.log' -o -name 'maigret_*.log'
} | tr '[:upper:]' '[:lower:]' | sed 's/^[^[:alnum:]]*//; s/[^[:alnum:]@._+-]*$//' | register_list "emails" "emails.txt"

{
    extract_selected_matches '([0-9]{1,3}\.){3}[0-9]{1,3}' -name 'nmap_*.log' -o -name 'whois_*.log' -o -name 'dig_*.log' -o -name 'theharvester_*.log' -o -name 'spiderfoot_*.log' -o -name 'webprobe_*.log'
} | register_list "ipv4" "ipv4.txt"

{
    extract_selected_matches '([0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}' -name 'whois_*.log' -o -name 'dig_*.log' -o -name 'spiderfoot_*.log'
} | tr '[:upper:]' '[:lower:]' | register_list "ipv6" "ipv6.txt"

{
    extract_selected_matches 'https?://[^"[:space:]]+' -name 'webprobe_*.log' -o -name 'theharvester_*.log' -o -name 'spiderfoot_*.log' -o -name 'sherlock_*.log' -o -name 'maigret_*.log' -o -name 'sylva_*.log'
} | register_list "urls" "urls.txt"

{
    extract_selected_matches 'AS[0-9]+' -name 'whois_*.log' -o -name 'spiderfoot_*.log'
} | tr '[:lower:]' '[:upper:]' | register_list "asns" "asns.txt"

{
    extract_selected_matches '(bc1|[13])[a-zA-HJ-NP-Z0-9]{25,62}' -name 'spiderfoot_*.log' -o -name 'theharvester_*.log'
} | register_list "bitcoin" "bitcoin.txt"

{
    find "$OUTPUT_DIR" -maxdepth 1 -name 'spiderfoot_phone_*.log' -printf '%f
' 2>/dev/null | sed -E 's/^spiderfoot_phone_//; s/\.log$//'
    extract_selected_matches '\+[0-9]{7,15}' -name 'theharvester_*.log' -o -name 'spiderfoot_*.log' -o -name 'numspy_*.log'
} | register_list "phones" "phones.txt"

write_derived_lists

print_section "LIST FILES"
add_list_to_summary "Domains and hosts" "domains.txt"
add_list_to_summary "Emails" "emails.txt"
add_list_to_summary "IPv4" "ipv4.txt"
add_list_to_summary "IPv6" "ipv6.txt"
add_list_to_summary "URLs" "urls.txt"
add_list_to_summary "ASNs" "asns.txt"
add_list_to_summary "Bitcoin" "bitcoin.txt"
add_list_to_summary "Phones" "phones.txt"
add_list_to_summary "Web titles" "web_titles.txt"
add_list_to_summary "HTTP servers" "http_servers.txt"
add_list_to_summary "Redirect locations" "redirect_locations.txt"
add_list_to_summary "Open ports" "open_ports.txt"
add_list_to_summary "Nameservers" "nameservers.txt"
add_list_to_summary "Registrars" "registrars.txt"
add_list_to_summary "Organizations" "organizations.txt"
add_list_to_summary "Sherlock profiles" "sherlock_profiles.txt"
add_list_to_summary "Maigret profiles" "maigret_profiles.txt"
add_list_to_summary "Holehe positive sites" "holehe_positive_sites.txt"
add_list_to_summary "Sylva branches" "sylva_branches.txt"
add_list_to_summary "Sylva sources" "sylva_sources.txt"
add_list_to_summary "Subfinder hosts" "subfinder_hosts.txt"
add_list_to_summary "Amass hosts" "amass_hosts.txt"
add_list_to_summary "NumSpy regions" "numspy_regions.txt"
add_list_to_summary "NumSpy status" "numspy_status.txt"
add_list_to_summary "Metasploit queries" "metasploit_queries.txt"
printf 'Combined TSV: %s\n' "$COMBINED_TSV" >> "$SUMMARY_FILE"
printf 'Counts TSV: %s\n' "$COUNTS_TSV" >> "$SUMMARY_FILE"

summarize_file_block "NMAP DETAILS" 'nmap_*.log' nmap
summarize_file_block "DIG DETAILS" 'dig_*.log' dig
summarize_file_block "WEB PROBE DETAILS" 'webprobe_*.log' web
summarize_file_block "WHOIS DETAILS" 'whois_*.log' whois
summarize_file_block "THEHARVESTER DETAILS" 'theharvester_*.log' harvester
summarize_file_block "SHERLOCK DETAILS" 'sherlock_*.log' sherlock
summarize_file_block "MAIGRET DETAILS" 'maigret_*.log' maigret
summarize_file_block "HOLEHE DETAILS" 'holehe_*.log' holehe
summarize_file_block "SYLVA DETAILS" 'sylva_*.log' sylva
summarize_file_block "SUBFINDER DETAILS" 'subfinder_*.log' subfinder
summarize_file_block "AMASS DETAILS" 'amass_*.log' amass
summarize_file_block "NUMSPY DETAILS" 'numspy_*.log' numspy
summarize_file_block "METASPLOIT SEARCH DETAILS" 'metasploit_search_*.log' metasploit
summarize_file_block "SPIDERFOOT DETAILS" 'spiderfoot_*.log' spiderfoot
summarize_file_block "OSM DETAILS" 'osm_*_summary.json' osm

printf '\nSummary written to %s\n' "$SUMMARY_FILE"
printf 'List directory: %s\n' "$LISTS_DIR"
printf 'Combined TSV: %s\n' "$COMBINED_TSV"
printf 'Counts TSV: %s\n' "$COUNTS_TSV"
