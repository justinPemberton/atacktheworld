# Defensive Exposure Review Button

## Purpose

Add a bottom-of-page button that reviews the current `attacktheworldv0.0.1.sh` run and highlights likely exposure surfaces from the generated output.

The review is defensive only. It should summarize exposed services, product banners, and hardening priorities from the run data. It should not search Metasploit, suggest exploit modules, or recommend exploitation steps.

## Primary Data Sources

- `intel_summary.txt`
- `nmap_*.log`
- `webprobe_*.log`
- `whois_*.log`
- `intel_counts.tsv`
- `intel_indicators.tsv`

## Button Placement

- Place the button near the bottom of the results area, below `Tool Results` and near the transcript section.
- Label: `Review Exposure`

## Expected UI Behavior

When clicked, expand a panel with:

1. Summary cards
- Open TCP services
- Cleartext services
- Remote access services
- Observed products

2. Exposure findings
- One card per finding
- Severity label: `high`, `medium`, `low`
- Short defensive explanation
- Hardening direction only

3. Scope note
- State clearly that the review is based on the current run output
- State clearly that it does not perform exploit lookup

## Example Findings

- Remote access services are exposed
- Cleartext protocols need review
- Mail retrieval services are reachable
- Public web stack is reachable
- Service fingerprinting data is visible

## Parsing Rules

### From nmap

Parse lines like:

```text
22/tcp  open   ssh      OpenSSH 10.0p2 Debian 7+deb13u1
80/tcp  open   http     Apache httpd 2.4.66
110/tcp open   pop3
143/tcp open   imap
443/tcp open   ssl/http Apache httpd 2.4.66
```

Extract:

- Port
- Service name
- Product banner when present

### From web probe

Parse headers like:

```text
Server: GitHub.com
server: ESF
```

Use them as observed product or fingerprint data.

## Risk Logic

### High

- Cleartext-capable services exposed on the public side, such as:
  - `21/tcp`
  - `110/tcp`
  - `143/tcp`

### Medium

- Remote access exposure:
  - `22/tcp`
- Public web exposure:
  - `80/tcp`
  - `443/tcp`

### Low

- Product banners or server headers visible

## Non-Goals

- No Metasploit module lookup
- No exploit recommendations
- No proof-of-concept selection
- No exploitability scoring tied to offensive tooling

## Implementation Notes

- Keep the logic client-side inside the results component unless the parser becomes too large.
- Reuse existing run data already returned by the backend.
- Continue treating `intel_summary.txt` as the primary summary artifact for the run.

## Acceptance Criteria

- Button appears in the results area
- Clicking it opens a defensive exposure summary
- Findings are derived from the current run output
- The review works even when only partial tool output exists
- No Metasploit or exploit lookup behavior is present
