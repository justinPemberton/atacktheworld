#!/bin/bash

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TIMESTAMP="$(date +%Y%m%d_%H%M%S)"
OUTPUT_DIR="${SCRIPT_DIR}/attacktheworld_output_${TIMESTAMP}"
mkdir -p "$OUTPUT_DIR"

SPIDERFOOT_CMD=()
if [[ -x "${SCRIPT_DIR}/venv/bin/python" && -f "${SCRIPT_DIR}/sf.py" ]]; then
    SPIDERFOOT_CMD=("${SCRIPT_DIR}/venv/bin/python" "${SCRIPT_DIR}/sf.py")
elif command -v spiderfoot >/dev/null 2>&1; then
    SPIDERFOOT_CMD=("spiderfoot")
fi

log() {
    printf '[*] %s\n' "$*"
}

warn() {
    printf '[!] %s\n' "$*" >&2
}

command_exists() {
    command -v "$1" >/dev/null 2>&1
}

TOOL_SEARCH_DIRS=()

add_tool_search_dir() {
    local dir="$1"
    local existing

    [[ -n "$dir" && -d "$dir" ]] || return 0
    for existing in "${TOOL_SEARCH_DIRS[@]}"; do
        [[ "$existing" == "$dir" ]] && return 0
    done
    TOOL_SEARCH_DIRS+=("$dir")
}

if [[ -n "${HOME:-}" ]]; then
    add_tool_search_dir "${HOME}/.local/bin"
fi

if [[ -n "${SUDO_USER:-}" ]] && command_exists getent; then
    SUDO_HOME="$(getent passwd "$SUDO_USER" | cut -d: -f6)"
    add_tool_search_dir "${SUDO_HOME}/.local/bin"
fi

if [[ "$SCRIPT_DIR" =~ ^(/home/[^/]+)($|/) ]]; then
    add_tool_search_dir "${BASH_REMATCH[1]}/.local/bin"
fi

resolve_tool_path() {
    local tool="$1"
    local dir

    if [[ -x "${SCRIPT_DIR}/venv/bin/${tool}" ]]; then
        printf '%s' "${SCRIPT_DIR}/venv/bin/${tool}"
        return 0
    fi

    for dir in "${TOOL_SEARCH_DIRS[@]}"; do
        if [[ -x "${dir}/${tool}" ]]; then
            printf '%s' "${dir}/${tool}"
            return 0
        fi
    done

    if command_exists "$tool"; then
        command -v "$tool"
        return 0
    fi

    return 1
}

PYTHON_BIN=""
if [[ -x "${SCRIPT_DIR}/venv/bin/python" ]]; then
    PYTHON_BIN="${SCRIPT_DIR}/venv/bin/python"
elif command_exists python3; then
    PYTHON_BIN="$(command -v python3)"
fi
PHONE_REGION="${PHONE_REGION:-US}"
DOMAIN_ENUM_MODE="$(printf '%s' "${DOMAIN_ENUM_MODE:-clean}" | tr '[:upper:]' '[:lower:]')"
ENABLE_SPIDERFOOT="${ENABLE_SPIDERFOOT:-1}"
ENABLE_SHERLOCK="${ENABLE_SHERLOCK:-1}"
ENABLE_MAIGRET="${ENABLE_MAIGRET:-1}"
ENABLE_SYLVA="${ENABLE_SYLVA:-1}"
ENABLE_HOLEHE="${ENABLE_HOLEHE:-1}"
ENABLE_NUMSPY="${ENABLE_NUMSPY:-1}"
ENABLE_NMAP="${ENABLE_NMAP:-1}"
ENABLE_THEHARVESTER="${ENABLE_THEHARVESTER:-1}"
ENABLE_SUBFINDER="${ENABLE_SUBFINDER:-1}"
ENABLE_AMASS="${ENABLE_AMASS:-1}"
ENABLE_DIG="${ENABLE_DIG:-1}"
ENABLE_WEB_PROBE="${ENABLE_WEB_PROBE:-1}"
ENABLE_WHOIS="${ENABLE_WHOIS:-1}"
ENABLE_METASPLOIT="${ENABLE_METASPLOIT:-1}"
ENABLE_OSM="${ENABLE_OSM:-1}"
PUBLIC_MAIL_DOMAIN_FILTER="${PUBLIC_MAIL_DOMAIN_FILTER:-1}"
DISCOVERED_IP_NMAP="${DISCOVERED_IP_NMAP:-1}"
DISCOVERED_IP_NMAP_LIMIT="${DISCOVERED_IP_NMAP_LIMIT:-25}"
METASPLOIT_SEARCH_LIMIT="${METASPLOIT_SEARCH_LIMIT:-25}"
MAX_PARALLEL_JOBS="${MAX_PARALLEL_JOBS:-13}"
AVAILABLE_CPU_CORES=0
DISCOVERED_IP_NMAP_TARGETS=()
METASPLOIT_SEARCH_COUNT=0

if command_exists nproc; then
    AVAILABLE_CPU_CORES="$(nproc 2>/dev/null || printf '0')"
fi

if ! [[ "$MAX_PARALLEL_JOBS" =~ ^[0-9]+$ ]] || (( MAX_PARALLEL_JOBS < 1 )); then
    MAX_PARALLEL_JOBS=1
fi

if [[ "$AVAILABLE_CPU_CORES" =~ ^[0-9]+$ ]] && (( AVAILABLE_CPU_CORES > 0 )) && (( MAX_PARALLEL_JOBS > AVAILABLE_CPU_CORES )); then
    warn "Reducing MAX_PARALLEL_JOBS from ${MAX_PARALLEL_JOBS} to ${AVAILABLE_CPU_CORES} to match available CPU cores"
    MAX_PARALLEL_JOBS="$AVAILABLE_CPU_CORES"
fi

python_has_module() {
    local module="$1"
    [[ -n "$PYTHON_BIN" ]] || return 1
    "$PYTHON_BIN" -c 'import importlib.util, sys; sys.exit(0 if importlib.util.find_spec(sys.argv[1]) else 1)' "$module" >/dev/null 2>&1
}

SHERLOCK_CMD="$(resolve_tool_path sherlock 2>/dev/null || true)"
HOLEHE_CMD="$(resolve_tool_path holehe 2>/dev/null || true)"
SYLVA_CMD="$(resolve_tool_path sylva 2>/dev/null || true)"
MAIGRET_CMD="$(resolve_tool_path maigret 2>/dev/null || true)"
SUBFINDER_CMD="$(resolve_tool_path subfinder 2>/dev/null || true)"
AMASS_CMD="$(resolve_tool_path amass 2>/dev/null || true)"
METASPLOIT_CMD="$(resolve_tool_path msfconsole 2>/dev/null || true)"
NUMSPY_MODULE=""
if python_has_module numspy; then
    NUMSPY_MODULE="numspy"
elif python_has_module Numspy; then
    NUMSPY_MODULE="Numspy"
fi

trim() {
    local s="$1"
    s="${s#"${s%%[![:space:]]*}"}"
    s="${s%"${s##*[![:space:]]}"}"
    printf '%s' "$s"
}

sanitize_filename() {
    local value="$1"
    value="${value//\//_}"
    value="${value// /_}"
    value="${value//:/_}"
    value="${value//[^A-Za-z0-9._-]/_}"
    printf '%s' "$value"
}

sanitize_metasploit_query() {
    local value="$1"
    value="$(printf '%s' "$value" | tr '[:upper:]' '[:lower:]' | tr -cd '[:alnum:][:space:]._/-')"
    value="$(printf '%s' "$value" | tr -s ' ')"
    value="$(trim "$value")"
    printf '%s' "$value"
}

normalize_username_part() {
    local value="$1"
    printf '%s' "$value" | tr '[:upper:]' '[:lower:]' | tr -cd '[:alnum:]'
}

digits_only() {
    printf '%s' "$1" | tr -cd '0-9'
}

normalize_phone_for_region() {
    local phone="$1"
    local digits

    digits="$(digits_only "$phone")"
    if [[ "$PHONE_REGION" == "US" ]]; then
        if [[ "${#digits}" -eq 10 ]]; then
            printf '1%s' "$digits"
            return 0
        fi
    fi

    printf '%s' "$digits"
}

split_semicolon_list() {
    local input="$1"
    local -n out_ref="$2"
    local item
    out_ref=()
    IFS=';' read -r -a out_ref <<< "$input"
    for item in "${!out_ref[@]}"; do
        out_ref[$item]="$(trim "${out_ref[$item]}")"
    done
}

dedupe_array() {
    local -n arr_ref="$1"
    local -A seen=()
    local deduped=()
    local item
    for item in "${arr_ref[@]}"; do
        item="$(trim "$item")"
        [[ -z "$item" ]] && continue
        if [[ -z "${seen[$item]+x}" ]]; then
            seen[$item]=1
            deduped+=("$item")
        fi
    done
    arr_ref=("${deduped[@]}")
}

add_generated_username_variants() {
    local first
    local last
    local first_clean
    local last_clean
    local before_count="${#usernames[@]}"

    for first in "${name[@]}"; do
        first_clean="$(normalize_username_part "$first")"
        [[ -n "$first_clean" ]] || continue
        for last in "${last_name[@]}"; do
            last_clean="$(normalize_username_part "$last")"
            [[ -n "$last_clean" ]] || continue

            append_unique "${first_clean}${last_clean}" usernames
            append_unique "${first_clean}.${last_clean}" usernames
            append_unique "${first_clean}_${last_clean}" usernames
            append_unique "${first_clean:0:1}${last_clean}" usernames
            append_unique "${first_clean}${last_clean:0:1}" usernames
        done
    done

    dedupe_array usernames
    if (( ${#usernames[@]} > before_count )); then
        log "Generated $(( ${#usernames[@]} - before_count )) username variants from names"
    fi
}

extract_domain_from_email() {
    local email="$1"
    [[ "$email" == *@* ]] || return 1
    printf '%s' "${email##*@}"
}

extract_root_domain_from_hostname() {
    local host="$1"
    IFS='.' read -r -a parts <<< "$host"
    if (( ${#parts[@]} >= 2 )); then
        printf '%s.%s' "${parts[${#parts[@]}-2]}" "${parts[${#parts[@]}-1]}"
    fi
}

is_public_mail_domain() {
    local domain
    domain="$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')"

    case "$domain" in
        gmail.com|googlemail.com|outlook.com|hotmail.com|live.com|msn.com|yahoo.com|ymail.com|rocketmail.com|icloud.com|me.com|mac.com|protonmail.com|proton.me|pm.me|aol.com|gmx.com|gmx.net|mail.com|fastmail.com|zoho.com|yandex.com|yandex.ru|qq.com)
            return 0
            ;;
    esac

    return 1
}

domain_expansion_allowed() {
    local domain="$1"

    if [[ "$PUBLIC_MAIL_DOMAIN_FILTER" == "1" ]] && is_public_mail_domain "$domain"; then
        warn "Skipping subdomain expansion for public mailbox domain ${domain}; set PUBLIC_MAIL_DOMAIN_FILTER=0 to override"
        return 1
    fi

    return 0
}

append_unique() {
    local value="$1"
    local -n arr_ref="$2"
    local existing
    value="$(trim "$value")"
    [[ -z "$value" ]] && return 0
    for existing in "${arr_ref[@]}"; do
        [[ "$existing" == "$value" ]] && return 0
    done
    arr_ref+=("$value")
}

array_contains() {
    local needle="$1"
    shift
    local item
    for item in "$@"; do
        [[ "$item" == "$needle" ]] && return 0
    done
    return 1
}

is_valid_ipv4() {
    local ip="$1"
    local octet

    [[ "$ip" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || return 1
    IFS='.' read -r -a octets <<< "$ip"
    for octet in "${octets[@]}"; do
        [[ "$octet" =~ ^[0-9]+$ ]] || return 1
        (( octet >= 0 && octet <= 255 )) || return 1
    done
    return 0
}

is_public_ipv4() {
    local ip="$1"
    local o1 o2 o3 o4

    is_valid_ipv4 "$ip" || return 1
    IFS='.' read -r o1 o2 o3 o4 <<< "$ip"

    if (( o1 == 0 || o1 == 10 || o1 == 127 )); then
        return 1
    fi
    if (( o1 == 100 && o2 >= 64 && o2 <= 127 )); then
        return 1
    fi
    if (( o1 == 169 && o2 == 254 )); then
        return 1
    fi
    if (( o1 == 172 && o2 >= 16 && o2 <= 31 )); then
        return 1
    fi
    if (( o1 == 192 && o2 == 168 )); then
        return 1
    fi
    if (( o1 >= 224 )); then
        return 1
    fi

    return 0
}

collect_discovered_ipv4_targets() {
    local -n out_ref="$1"
    local file
    local candidate

    out_ref=()
    shopt -s nullglob
    for file in \
        "$OUTPUT_DIR"/spiderfoot_*.log \
        "$OUTPUT_DIR"/theharvester_*.log \
        "$OUTPUT_DIR"/dig_*.log \
        "$OUTPUT_DIR"/webprobe_*.log \
        "$OUTPUT_DIR"/whois_*.log \
        "$OUTPUT_DIR"/subfinder_*.log \
        "$OUTPUT_DIR"/amass_*.log; do
        while IFS= read -r candidate; do
            if is_public_ipv4 "$candidate"; then
                append_unique "$candidate" out_ref
            fi
        done < <(grep -oE '([0-9]{1,3}\.){3}[0-9]{1,3}' "$file" 2>/dev/null || true)
    done
    shopt -u nullglob
}

run_discovered_ipv4_nmap() {
    local discovered_ips=()
    local ip
    local scanned=0

    if [[ "$DISCOVERED_IP_NMAP" != "1" ]]; then
        warn "discovered IPv4 nmap is disabled; set DISCOVERED_IP_NMAP=1 to enable it"
        return 0
    fi

    if ! command_exists nmap; then
        warn "nmap is not installed; skipping discovered IPv4 light scans"
        return 0
    fi

    collect_discovered_ipv4_targets discovered_ips
    for ip in "${discovered_ips[@]}"; do
        if array_contains "$ip" "${ip4[@]}"; then
            continue
        fi
        if (( scanned >= DISCOVERED_IP_NMAP_LIMIT )); then
            warn "Reached DISCOVERED_IP_NMAP_LIMIT=${DISCOVERED_IP_NMAP_LIMIT}; skipping additional discovered IPv4 targets"
            break
        fi
        append_unique "$ip" DISCOVERED_IP_NMAP_TARGETS
        run_parallel_task run_nmap_single "light_discovered" "$ip" -Pn -F
        ((scanned++))
    done

    wait_for_parallel_tasks || true

    if (( scanned == 0 )); then
        log "No additional public IPv4 targets discovered for light nmap"
    fi
}

extract_hosts_for_domain() {
    local infile="$1"
    local domain="$2"
    local domain_pattern
    local domain_lc

    [[ -s "$infile" && -n "$domain" ]] || return 0

    domain_lc="$(printf '%s' "$domain" | tr '[:upper:]' '[:lower:]')"
    domain_pattern="${domain_lc//./\\.}"

    grep -oiE "([A-Za-z0-9_-]+\\.)*${domain_pattern}" "$infile" 2>/dev/null \
        | tr '[:upper:]' '[:lower:]' \
        | sed 's/^\.*//; s/\.*$//' \
        | awk -v domain="$domain_lc" '$0 == domain || $0 ~ ("\\." domain "$")' \
        | sort -u
}

append_hosts_from_log() {
    local infile="$1"
    local domain="$2"
    local -n arr_ref="$3"
    local candidate

    while IFS= read -r candidate; do
        append_unique "$candidate" arr_ref
    done < <(extract_hosts_for_domain "$infile" "$domain")
}

run_and_capture() {
    local outfile="$1"
    shift
    "$@" >"$outfile" 2>&1
    local rc=$?
    if (( rc != 0 )); then
        warn "Command failed (${rc}): $*"
        warn "See log: $outfile"
    fi
    return $rc
}

parallel_job_count() {
    jobs -pr | wc -l
}

wait_for_parallel_slot() {
    while (( $(parallel_job_count) >= MAX_PARALLEL_JOBS )); do
        wait -n || true
    done
}

run_parallel_task() {
    if (( MAX_PARALLEL_JOBS <= 1 )); then
        "$@"
        return $?
    fi

    wait_for_parallel_slot
    "$@" &
}

wait_for_parallel_tasks() {
    local rc=0
    local job_rc

    while (( $(parallel_job_count) > 0 )); do
        if wait -n; then
            continue
        fi
        job_rc=$?
        if (( rc == 0 )); then
            rc=$job_rc
        fi
    done

    return $rc
}

run_spiderfoot() {
    local target="$1"
    local label="$2"
    local file_tag

    if (( ${#SPIDERFOOT_CMD[@]} == 0 )); then
        warn "SpiderFoot is not available; skipping target: $target"
        return 0
    fi

    file_tag="$(sanitize_filename "${label}_${target}")"
    log "SpiderFoot scan: ${label} -> ${target}"
    run_and_capture \
        "${OUTPUT_DIR}/spiderfoot_${file_tag}.log" \
        "${SPIDERFOOT_CMD[@]}" -s "$target" -u passive -o json
}

run_nmap_single() {
    local phase="$1"
    local target="$2"
    shift 2
    [[ -z "$target" ]] && return 0
    if ! command_exists nmap; then
        warn "nmap is not installed; skipping ${phase}"
        return 0
    fi
    log "nmap ${phase}: ${target}"
    run_and_capture \
        "${OUTPUT_DIR}/nmap_$(sanitize_filename "${phase}_${target}").log" \
        nmap "$@" "$target"
}

run_dig_lookup() {
    local rrtype="$1"
    local target="$2"
    [[ -z "$target" ]] && return 0
    if ! command_exists dig; then
        warn "dig is not installed; skipping ${rrtype} for ${target}"
        return 0
    fi
    log "dig ${rrtype}: ${target}"
    if [[ "$rrtype" == "A_AAAA" ]]; then
        run_and_capture \
            "${OUTPUT_DIR}/dig_$(sanitize_filename "${rrtype}_${target}").log" \
            dig +short "$target"
    else
        run_and_capture \
            "${OUTPUT_DIR}/dig_$(sanitize_filename "${rrtype}_${target}").log" \
            dig +short "$rrtype" "$target"
    fi
}


run_web_probe() {
    local target="$1"
    local scheme="$2"
    local url="${scheme}://${target}"
    local outfile="${OUTPUT_DIR}/webprobe_$(sanitize_filename "${scheme}_${target}").log"
    local title

    [[ -z "$target" ]] && return 0
    if ! command_exists curl; then
        warn "curl is not installed; skipping web probe for ${url}"
        return 0
    fi

    log "web probe ${url}"
    {
        printf "URL: %s\n" "$url"
        printf "%s\n" "--- HEADERS ---"
        curl -k -I -L --max-time "${WEB_TIMEOUT_SECONDS:-20}" -A "attacktheworldv0.0.1/1.0" "$url" 2>&1
        printf "\n%s\n" "--- TITLE ---"
        title="$(curl -k -L --max-time "${WEB_TIMEOUT_SECONDS:-20}" -A "attacktheworldv0.0.1/1.0" "$url" 2>/dev/null | tr "\n" " " | sed -n "s:.*<title>\(.*\)</title>.*:\1:Ip" | head -n 1)"
        if [[ -n "$title" ]]; then
            printf "%s\n" "$title"
        else
            printf "%s\n" "No HTML title found"
        fi
    } > "$outfile"
}
run_whois_lookup() {
    local label="$1"
    local target="$2"
    [[ -z "$target" ]] && return 0
    if ! command_exists whois; then
        warn "whois is not installed; skipping ${label} for ${target}"
        return 0
    fi
    log "whois ${label}: ${target}"
    run_and_capture \
        "${OUTPUT_DIR}/whois_$(sanitize_filename "${label}_${target}").log" \
        whois "$target"
}

run_theharvester() {
    local domain="$1"
    local backend="$2"
    local harvester_bin=""
    local outfile="${OUTPUT_DIR}/theharvester_$(sanitize_filename "${backend}_${domain}").log"
    local timeout_seconds="${HARVESTER_TIMEOUT_SECONDS:-120}"
    local rc

    [[ -z "$domain" ]] && return 0

    if [[ -x "${SCRIPT_DIR}/venv/bin/theHarvester" ]]; then
        harvester_bin="${SCRIPT_DIR}/venv/bin/theHarvester"
    elif command_exists theHarvester; then
        harvester_bin="$(command -v theHarvester)"
    else
        warn "theHarvester is not installed; skipping ${domain}"
        return 0
    fi

    log "theHarvester (${backend}): ${domain}"
    if command_exists timeout; then
        run_and_capture             "$outfile"             timeout "${timeout_seconds}s" "$harvester_bin" -d "$domain" -b "$backend" -l 200
        rc=$?
        if (( rc == 124 )); then
            warn "theHarvester timed out after ${timeout_seconds}s for ${domain} (${backend})"
        fi
        return 0
    fi

    run_and_capture         "$outfile"         "$harvester_bin" -d "$domain" -b "$backend" -l 200
}

run_sherlock() {
    local username="$1"
    local outfile="${OUTPUT_DIR}/sherlock_$(sanitize_filename "${username}").log"
    local resultfile="${OUTPUT_DIR}/sherlock_$(sanitize_filename "${username}").txt"
    local timeout_seconds="${SHERLOCK_TIMEOUT_SECONDS:-180}"
    local rc

    [[ -z "$username" ]] && return 0

    log "Sherlock: ${username}"
    if command_exists timeout; then
        run_and_capture \
            "$outfile" \
            timeout "${timeout_seconds}s" "$SHERLOCK_CMD" --print-found --output "$resultfile" "$username"
        rc=$?
        if (( rc == 124 )); then
            warn "Sherlock timed out after ${timeout_seconds}s for ${username}"
        fi
        return 0
    fi

    run_and_capture \
        "$outfile" \
        "$SHERLOCK_CMD" --print-found --output "$resultfile" "$username"
}

run_holehe() {
    local email="$1"
    local outfile="${OUTPUT_DIR}/holehe_$(sanitize_filename "${email}").log"
    local timeout_seconds="${HOLEHE_TIMEOUT_SECONDS:-180}"
    local rc

    [[ -z "$email" ]] && return 0

    log "Holehe: ${email}"
    if command_exists timeout; then
        run_and_capture \
            "$outfile" \
            timeout "${timeout_seconds}s" "$HOLEHE_CMD" "$email"
        rc=$?
        if (( rc == 124 )); then
            warn "Holehe timed out after ${timeout_seconds}s for ${email}"
        fi
        return 0
    fi

    run_and_capture \
        "$outfile" \
        "$HOLEHE_CMD" "$email"
}

run_sylva_branch() {
    local query="$1"
    local outfile="${OUTPUT_DIR}/sylva_$(sanitize_filename "${query}").log"
    local timeout_seconds="${SYLVA_TIMEOUT_SECONDS:-300}"
    local rc

    [[ -z "$query" ]] && return 0

    log "Sylva branch: ${query}"
    if command_exists timeout; then
        run_and_capture \
            "$outfile" \
            timeout "${timeout_seconds}s" "$SYLVA_CMD" branch "$query"
        rc=$?
        if (( rc == 124 )); then
            warn "Sylva timed out after ${timeout_seconds}s for ${query}"
        fi
        return 0
    fi

    run_and_capture \
        "$outfile" \
        "$SYLVA_CMD" branch "$query"
}

run_maigret() {
    local username="$1"
    local outfile="${OUTPUT_DIR}/maigret_$(sanitize_filename "${username}").log"
    local timeout_seconds="${MAIGRET_TIMEOUT_SECONDS:-300}"
    local rc

    [[ -z "$username" ]] && return 0

    log "Maigret: ${username}"
    if command_exists timeout; then
        run_and_capture \
            "$outfile" \
            timeout "${timeout_seconds}s" "$MAIGRET_CMD" "$username" -a --no-color --no-progressbar
        rc=$?
        if (( rc == 124 )); then
            warn "Maigret timed out after ${timeout_seconds}s for ${username}"
        fi
        return 0
    fi

    run_and_capture \
        "$outfile" \
        "$MAIGRET_CMD" "$username" -a --no-color --no-progressbar
}

run_subfinder() {
    local domain="$1"
    local outfile="${OUTPUT_DIR}/subfinder_$(sanitize_filename "${domain}").log"
    local timeout_seconds="${SUBFINDER_TIMEOUT_SECONDS:-180}"
    local rc

    [[ -z "$domain" ]] && return 0

    log "Subfinder: ${domain}"
    if command_exists timeout; then
        run_and_capture \
            "$outfile" \
            timeout "${timeout_seconds}s" "$SUBFINDER_CMD" -d "$domain" -silent -nc
        rc=$?
        if (( rc == 124 )); then
            warn "Subfinder timed out after ${timeout_seconds}s for ${domain}"
        fi
        return 0
    fi

    run_and_capture \
        "$outfile" \
        "$SUBFINDER_CMD" -d "$domain" -silent -nc
}

run_amass_enum() {
    local domain="$1"
    local outfile="${OUTPUT_DIR}/amass_$(sanitize_filename "${domain}").log"
    local timeout_seconds="${AMASS_TIMEOUT_SECONDS:-600}"
    local rc

    [[ -z "$domain" ]] && return 0

    log "Amass enum: ${domain}"
    if command_exists timeout; then
        run_and_capture \
            "$outfile" \
            timeout "${timeout_seconds}s" "$AMASS_CMD" enum -passive -nocolor -d "$domain"
        rc=$?
        if (( rc == 124 )); then
            warn "Amass timed out after ${timeout_seconds}s for ${domain}"
        fi
        return 0
    fi

    run_and_capture \
        "$outfile" \
        "$AMASS_CMD" enum -passive -nocolor -d "$domain"
}

run_numspy_python() {
    local phone="$1"
    "$PYTHON_BIN" - "$phone" "$NUMSPY_MODULE" "$PHONE_REGION" <<'PY'
import contextlib
import importlib
import io
import json
import socket
import sys

phone = sys.argv[1]
module_name = sys.argv[2]
region_hint = sys.argv[3]

import phonenumbers
from phonenumbers import PhoneNumberFormat, PhoneNumberType, carrier, geocoder, phonenumberutil, timezone

result = {
    "input": phone,
    "lookup_url": f"http://www.way2sms.com/LocateMobile/{phone}",
    "numspy_library": module_name,
    "numspy_status": "skipped",
    "phone_region_hint": region_hint,
}

try:
    parsed = phonenumbers.parse(phone, region_hint or None)
    result["possible"] = phonenumbers.is_possible_number(parsed)
    result["valid"] = phonenumbers.is_valid_number(parsed)
    result["normalized_digits"] = phone
    result["e164"] = phonenumbers.format_number(parsed, PhoneNumberFormat.E164)
    result["international"] = phonenumbers.format_number(parsed, PhoneNumberFormat.INTERNATIONAL)

    region_code = phonenumbers.region_code_for_number(parsed)
    if region_code:
        result["region_code"] = region_code

    location = geocoder.description_for_number(parsed, "en")
    if location:
        result["location"] = location

    provider = carrier.name_for_number(parsed, "en")
    if provider:
        result["carrier"] = provider

    time_zones = list(timezone.time_zones_for_number(parsed))
    if time_zones:
        result["timezones"] = time_zones

    number_type = PhoneNumberType.to_string(phonenumberutil.number_type(parsed))
    if number_type:
        result["number_type"] = number_type
except Exception as exc:
    result["parse_error"] = f"{type(exc).__name__}: {exc}"

try:
    import requests

    original_head = requests.head

    def head_with_timeout(*args, **kwargs):
        kwargs.setdefault("timeout", 15)
        return original_head(*args, **kwargs)

    requests.head = head_with_timeout
    socket.setdefaulttimeout(15)

    module = importlib.import_module(module_name)
    Way2sms = getattr(module, "Way2sms")
    client = Way2sms()

    captured_stdout = io.StringIO()
    with contextlib.redirect_stdout(captured_stdout):
        client.details(phone)

    details = [line.strip() for line in captured_stdout.getvalue().splitlines() if line.strip()]
    result["numspy_status"] = "ok"
    if details:
        result["numspy_output"] = details
except Exception as exc:
    result["numspy_status"] = "error"
    result["numspy_error"] = f"{type(exc).__name__}: {exc}"

print(json.dumps(result, indent=2, sort_keys=True))
PY
}

run_numspy_lookup() {
    local phone="$1"
    local normalized_phone
    local outfile="${OUTPUT_DIR}/numspy_$(sanitize_filename "${phone}").log"

    [[ -z "$phone" ]] && return 0

    normalized_phone="$(normalize_phone_for_region "$phone")"
    [[ -n "$normalized_phone" ]] || normalized_phone="$phone"

    log "NumSpy: ${phone}"
    run_and_capture \
        "$outfile" \
        run_numspy_python "$normalized_phone"
}

run_osm_lookup() {
    local addr="$1"
    local encoded
    local base
    [[ -z "$addr" ]] && return 0

    if ! command_exists curl || ! command_exists jq; then
        warn "curl or jq is not installed; skipping address lookup for ${addr}"
        return 0
    fi

    encoded="${addr// /+}"
    base="${OUTPUT_DIR}/osm_$(sanitize_filename "$addr")"
    log "OSM lookup: ${addr}"
    run_and_capture \
        "${base}.json" \
        curl -fsSL \
        -A "attacktheworldv0.0.1/1.0" \
        "https://nominatim.openstreetmap.org/search?q=${encoded}&format=json&limit=1"

    if [[ -s "${base}.json" ]]; then
        jq '.[0] | {display_name, lat, lon}' "${base}.json" > "${base}_summary.json" 2>/dev/null || true
    fi
}

collect_metasploit_queries() {
    local file

    shopt -s nullglob
    for file in "$OUTPUT_DIR"/nmap_*.log; do
        awk '
            /^[0-9]+\/(tcp|udp)[[:space:]]+open[[:space:]]+/ {
                service = $3
                detail = ""
                for (i = 4; i <= NF; i++) {
                    token = $i
                    if (token ~ /^\|/ || token ~ /^Service$/ || token ~ /^Info:/ || token ~ /^\(/) {
                        break
                    }
                    detail = detail (detail ? " " : "") token
                }

                if (detail != "" && detail != "unknown") {
                    print detail
                    print service " " detail
                } else if (service != "" && service != "unknown") {
                    print service
                }
            }
        ' "$file"
    done \
        | while IFS= read -r query; do
            query="$(sanitize_metasploit_query "$query")"
            [[ -n "$query" ]] || continue
            case "$query" in
                http|https|ssh|ssl|smtp|domain|unknown|tcpwrapped)
                    continue
                    ;;
            esac
            printf '%s\n' "$query"
        done \
        | sort -u
    shopt -u nullglob
}

run_metasploit_search() {
    local query="$1"
    local clean_query
    local outfile
    local timeout_seconds="${METASPLOIT_TIMEOUT_SECONDS:-120}"
    local console_cmd
    local rc=0

    [[ -n "$METASPLOIT_CMD" ]] || {
        warn "Metasploit is not installed; skipping search for ${query}"
        return 0
    }

    clean_query="$(sanitize_metasploit_query "$query")"
    [[ -n "$clean_query" ]] || return 0

    outfile="${OUTPUT_DIR}/metasploit_search_$(sanitize_filename "${clean_query}").log"
    console_cmd="search ${clean_query}; exit -y"

    log "Metasploit search: ${clean_query}"
    {
        printf 'Metasploit search query: %s\n' "$clean_query"
        if command_exists timeout; then
            timeout "${timeout_seconds}s" "$METASPLOIT_CMD" -q -x "$console_cmd"
            rc=$?
        else
            "$METASPLOIT_CMD" -q -x "$console_cmd"
            rc=$?
        fi
        exit "$rc"
    } >"$outfile" 2>&1
    rc=$?

    if (( rc == 124 )); then
        warn "Metasploit search timed out after ${timeout_seconds}s for query: ${clean_query}"
        return 0
    fi

    if (( rc != 0 )); then
        warn "Metasploit search failed (${rc}) for query: ${clean_query}"
        warn "See log: $outfile"
    fi

    return 0
}

read -r -p "Enter first name(s) (space-separated): " -a name
read -r -p "Enter last name(s) (space-separated): " -a last_name
read -r -p "Enter domains (space-separated): " -a domains
read -r -p "Enter username(s) (space-separated): " -a usernames
read -r -p "Enter home address(es) (separate multiple addresses with ';'): " address_input
read -r -p "Enter license plate number(s) (space-separated): " -a lic_number
read -r -p "Enter family member first name(s) (space-separated): " -a member_first
read -r -p "Enter family member last name(s) (space-separated): " -a member_last
read -r -p "Enter family member relationship(s) (space-separated): " -a member_relat
read -r -p "Enter IPv4 addresses (space-separated): " -a ip4
read -r -p "Enter IPv6 addresses (space-separated): " -a ip6
read -r -p "Enter hostnames/sub-domains (space-separated): " -a hostnames
read -r -p "Enter subnets (space-separated): " -a subnets
read -r -p "Enter Bitcoin addresses (space-separated): " -a btc
read -r -p "Enter e-mail addresses (space-separated): " -a emails
read -r -p "Enter phone numbers (space-separated, US default or E.164): " -a phones
read -r -p "Enter network ASNs (space-separated): " -a asns

split_semicolon_list "$address_input" address

dedupe_array name
dedupe_array last_name
dedupe_array domains
dedupe_array usernames
dedupe_array address
dedupe_array lic_number
dedupe_array member_first
dedupe_array member_last
dedupe_array member_relat
dedupe_array ip4
dedupe_array ip6
dedupe_array hostnames
dedupe_array subnets
dedupe_array btc
dedupe_array emails
dedupe_array phones
dedupe_array asns

add_generated_username_variants

for email in "${emails[@]}"; do
    append_unique "$(extract_domain_from_email "$email" 2>/dev/null || true)" domains
done

for host in "${hostnames[@]}"; do
    append_unique "$(extract_root_domain_from_hostname "$host" 2>/dev/null || true)" domains
done

dedupe_array domains

echo
log "Output directory: ${OUTPUT_DIR}"
log "Using up to ${MAX_PARALLEL_JOBS} parallel jobs${AVAILABLE_CPU_CORES:+ across ${AVAILABLE_CPU_CORES} CPU cores}"

echo
echo "==== SPIDERFOOT PIPELINE ===="
if [[ "$ENABLE_SPIDERFOOT" != "1" ]]; then
    warn "SpiderFoot pipeline disabled"
else
    for ip in "${ip4[@]}"; do
        run_parallel_task run_spiderfoot "$ip" "ipv4"
    done
    for email in "${emails[@]}"; do
        run_parallel_task run_spiderfoot "$email" "email"
    done
    for phone in "${phones[@]}"; do
        run_parallel_task run_spiderfoot "$phone" "phone"
    done
    for user in "${usernames[@]}"; do
        run_parallel_task run_spiderfoot "$user" "username"
    done
    for i in "${!name[@]}"; do
        full_name="$(trim "${name[i]} ${last_name[i]-}")"
        [[ -n "$full_name" ]] && run_parallel_task run_spiderfoot "$full_name" "human_name"
    done
    wait_for_parallel_tasks || true
fi

echo
echo "==== SHERLOCK PIPELINE ===="
if [[ "$ENABLE_SHERLOCK" != "1" ]]; then
    warn "Sherlock pipeline disabled"
elif (( ${#usernames[@]} == 0 )); then
    :
elif [[ -z "$SHERLOCK_CMD" ]]; then
    warn "sherlock is not installed; skipping username lookups"
else
    for user in "${usernames[@]}"; do
        run_parallel_task run_sherlock "$user"
    done
    wait_for_parallel_tasks || true
fi

echo
echo "==== MAIGRET PIPELINE ===="
if [[ "$ENABLE_MAIGRET" != "1" ]]; then
    warn "maigret is disabled; set ENABLE_MAIGRET=1 to enable the second-pass username sweep"
elif (( ${#usernames[@]} == 0 )); then
    :
elif [[ -z "$MAIGRET_CMD" ]]; then
    warn "maigret is not installed; skipping second-pass username lookups"
else
    for user in "${usernames[@]}"; do
        run_parallel_task run_maigret "$user"
    done
    wait_for_parallel_tasks || true
fi

echo
echo "==== SYLVA PIPELINE ===="
if [[ "$ENABLE_SYLVA" != "1" ]]; then
    warn "Sylva pipeline disabled"
elif (( ${#usernames[@]} == 0 )); then
    :
elif [[ -z "$SYLVA_CMD" ]]; then
    warn "sylva is not installed; skipping username lookups"
else
    for user in "${usernames[@]}"; do
        run_parallel_task run_sylva_branch "$user"
    done
    wait_for_parallel_tasks || true
fi

echo
echo "==== HOLEHE PIPELINE ===="
if [[ "$ENABLE_HOLEHE" != "1" ]]; then
    warn "Holehe pipeline disabled"
elif (( ${#emails[@]} == 0 )); then
    :
elif [[ -z "$HOLEHE_CMD" ]]; then
    warn "holehe is not installed; skipping e-mail lookups"
else
    for email in "${emails[@]}"; do
        run_parallel_task run_holehe "$email"
    done
    wait_for_parallel_tasks || true
fi

echo
echo "==== NUMSPY PIPELINE ===="
if [[ "$ENABLE_NUMSPY" != "1" ]]; then
    warn "NumSpy pipeline disabled"
elif (( ${#phones[@]} == 0 )); then
    :
elif [[ -z "$NUMSPY_MODULE" ]]; then
    warn "numspy is not installed; skipping phone lookups"
else
    for phone in "${phones[@]}"; do
        run_parallel_task run_numspy_lookup "$phone"
    done
    wait_for_parallel_tasks || true
fi

echo
echo "==== NMAP PIPELINE ===="
if [[ "$ENABLE_NMAP" != "1" ]]; then
    warn "nmap pipeline disabled"
else
    for subnet in "${subnets[@]}"; do
        run_parallel_task run_nmap_single "discovery" "$subnet" -sn
    done
    for ip in "${ip4[@]}"; do
        run_parallel_task run_nmap_single "quick" "$ip" -F
    done
    for ip in "${ip4[@]}"; do
        run_parallel_task run_nmap_single "deep" "$ip" -sV -O
    done
    for ip in "${ip6[@]}"; do
        run_parallel_task run_nmap_single "ipv6" "$ip" -6 -sV
    done
    wait_for_parallel_tasks || true
fi

echo
echo "==== THEHARVESTER PIPELINE ===="
if [[ "$ENABLE_THEHARVESTER" != "1" ]]; then
    warn "theHarvester pipeline disabled"
else
    for domain in "${domains[@]}"; do
        run_parallel_task run_theharvester "$domain" all
    done
    for domain in "${domains[@]}"; do
        run_parallel_task run_theharvester "$domain" crtsh
    done
    wait_for_parallel_tasks || true
fi

echo
echo "==== DOMAIN EXPANSION PIPELINE ===="
if [[ "$ENABLE_SUBFINDER" != "1" && "$ENABLE_AMASS" != "1" ]]; then
    warn "domain expansion pipeline disabled"
elif (( ${#domains[@]} == 0 )); then
    :
else
    if [[ "$ENABLE_SUBFINDER" != "1" ]]; then
        warn "subfinder is disabled; skipping passive subdomain expansion"
    elif [[ -z "$SUBFINDER_CMD" ]]; then
        warn "subfinder is not installed; skipping passive subdomain expansion"
    else
        for domain in "${domains[@]}"; do
            domain_expansion_allowed "$domain" || continue
            run_parallel_task run_subfinder "$domain"
        done
        wait_for_parallel_tasks || true
        for domain in "${domains[@]}"; do
            domain_expansion_allowed "$domain" || continue
            append_hosts_from_log "${OUTPUT_DIR}/subfinder_$(sanitize_filename "${domain}").log" "$domain" hostnames
        done
    fi

    if [[ "$ENABLE_AMASS" != "1" ]]; then
        warn "amass is disabled; skipping deep domain expansion"
    elif [[ "$DOMAIN_ENUM_MODE" == "deep" ]]; then
        if [[ -z "$AMASS_CMD" ]]; then
            warn "amass is not installed; skipping deep domain expansion"
        else
            for domain in "${domains[@]}"; do
                domain_expansion_allowed "$domain" || continue
                run_parallel_task run_amass_enum "$domain"
            done
            wait_for_parallel_tasks || true
            for domain in "${domains[@]}"; do
                domain_expansion_allowed "$domain" || continue
                append_hosts_from_log "${OUTPUT_DIR}/amass_$(sanitize_filename "${domain}").log" "$domain" hostnames
            done
        fi
    else
        warn "amass deep mode is disabled; set DOMAIN_ENUM_MODE=deep to enable it"
    fi
fi

dedupe_array hostnames

echo
echo "==== DIG PIPELINE ===="
if [[ "$ENABLE_DIG" != "1" ]]; then
    warn "dig pipeline disabled"
else
    for host in "${hostnames[@]}"; do
        run_parallel_task run_dig_lookup "A_AAAA" "$host"
    done
    for domain in "${domains[@]}"; do
        run_parallel_task run_dig_lookup "MX" "$domain"
        run_parallel_task run_dig_lookup "NS" "$domain"
        run_parallel_task run_dig_lookup "TXT" "$domain"
    done
    wait_for_parallel_tasks || true
fi

echo
echo
echo "==== WEB PROBE PIPELINE ===="
if [[ "$ENABLE_WEB_PROBE" != "1" ]]; then
    warn "web probe pipeline disabled"
else
    probe_targets=()
    for domain in "${domains[@]}"; do
        append_unique "$domain" probe_targets
    done
    for host in "${hostnames[@]}"; do
        append_unique "$host" probe_targets
    done
    for target in "${probe_targets[@]}"; do
        run_parallel_task run_web_probe "$target" https
        run_parallel_task run_web_probe "$target" http
    done
    wait_for_parallel_tasks || true
fi

echo "==== WHOIS PIPELINE ===="
if [[ "$ENABLE_WHOIS" != "1" ]]; then
    warn "whois pipeline disabled"
else
    for domain in "${domains[@]}"; do
        run_parallel_task run_whois_lookup "domain" "$domain"
    done
    for ip in "${ip4[@]}"; do
        run_parallel_task run_whois_lookup "ip" "$ip"
    done
    for subnet in "${subnets[@]}"; do
        run_parallel_task run_whois_lookup "subnet" "$subnet"
    done
    for asn in "${asns[@]}"; do
        run_parallel_task run_whois_lookup "asn" "AS${asn}"
    done
    wait_for_parallel_tasks || true
fi

echo
echo "==== DISCOVERED IP NMAP PIPELINE ===="
if [[ "$ENABLE_NMAP" != "1" ]]; then
    warn "discovered IP nmap pipeline disabled"
else
    run_discovered_ipv4_nmap
fi

echo
echo "==== METASPLOIT SEARCH PIPELINE ===="
if [[ "$ENABLE_METASPLOIT" != "1" ]]; then
    warn "Metasploit search pipeline disabled"
elif [[ -z "$METASPLOIT_CMD" ]]; then
    warn "msfconsole is not installed; skipping Metasploit searches"
else
    METASPLOIT_SEARCH_COUNT=0
    while IFS= read -r query; do
        [[ -n "$query" ]] || continue
        if [[ "$METASPLOIT_SEARCH_LIMIT" =~ ^[0-9]+$ ]] && (( METASPLOIT_SEARCH_COUNT >= METASPLOIT_SEARCH_LIMIT )); then
            warn "Reached METASPLOIT_SEARCH_LIMIT=${METASPLOIT_SEARCH_LIMIT}; skipping additional Metasploit searches"
            break
        fi
        run_parallel_task run_metasploit_search "$query"
        ((METASPLOIT_SEARCH_COUNT+=1))
    done < <(collect_metasploit_queries)
    wait_for_parallel_tasks || true

    if (( METASPLOIT_SEARCH_COUNT == 0 )); then
        log "No Nmap-derived service fingerprints found for Metasploit search"
    fi
fi

echo
echo "==== ADDRESS INTEL (OSM) ===="
if [[ "$ENABLE_OSM" != "1" ]]; then
    warn "address intel pipeline disabled"
else
    for addr in "${address[@]}"; do
        run_parallel_task run_osm_lookup "$addr"
    done
    wait_for_parallel_tasks || true
fi

echo
echo "==== LOCAL SUMMARY ===="
printf 'Domains: %s\n' "${#domains[@]}"
printf 'Usernames: %s\n' "${#usernames[@]}"
printf 'Parallel jobs: %s\n' "${MAX_PARALLEL_JOBS}"
printf 'IPv4: %s\n' "${#ip4[@]}"
printf 'Discovered IPv4 light scans: %s\n' "${#DISCOVERED_IP_NMAP_TARGETS[@]}"
printf 'IPv6: %s\n' "${#ip6[@]}"
printf 'Hostnames: %s\n' "${#hostnames[@]}"
printf 'Subnets: %s\n' "${#subnets[@]}"
printf 'Emails: %s\n' "${#emails[@]}"
printf 'Phones: %s\n' "${#phones[@]}"
printf 'Addresses: %s\n' "${#address[@]}"
printf 'ASNs: %s\n' "${#asns[@]}"
printf 'Bitcoin addresses: %s\n' "${#btc[@]}"
printf 'Metasploit searches: %s\n' "${METASPLOIT_SEARCH_COUNT}"

if [[ -x "${SCRIPT_DIR}/condense_attack_logs.sh" ]]; then
    "${SCRIPT_DIR}/condense_attack_logs.sh" "$OUTPUT_DIR" >/dev/null 2>&1 || warn "Failed to build condensed summary"
    if [[ -f "${OUTPUT_DIR}/intel_summary.txt" ]]; then
        log "Condensed summary written to ${OUTPUT_DIR}/intel_summary.txt"
    fi
    if [[ -d "${OUTPUT_DIR}/lists" ]]; then
        log "Indicator lists written to ${OUTPUT_DIR}/lists"
    fi
    if [[ -f "${OUTPUT_DIR}/intel_indicators.tsv" ]]; then
        log "Combined indicator TSV written to ${OUTPUT_DIR}/intel_indicators.tsv"
    fi
    if [[ -f "${OUTPUT_DIR}/intel_counts.tsv" ]]; then
        log "Indicator counts TSV written to ${OUTPUT_DIR}/intel_counts.tsv"
    fi
fi

echo
log "Completed. Logs and results were written to ${OUTPUT_DIR}"
