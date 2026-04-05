from __future__ import annotations

import asyncio
import importlib.util
import mimetypes
import os
import re
import shutil
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field


BACKEND_DIR = Path(__file__).resolve().parent
APP_DIR = BACKEND_DIR.parent
REPO_DIR = Path(os.getenv("ATTACKTHEWORLD_REPO_DIR", str(APP_DIR.parent))).resolve()
FRONTEND_DIST = Path(os.getenv("ATTACKTHEWORLD_FRONTEND_DIST", str(APP_DIR / "frontend" / "dist"))).resolve()
SCRIPT_PATH = REPO_DIR / "attacktheworldv0.0.1.sh"
VENV_PYTHON = REPO_DIR / "venv" / "bin" / "python"
OUTPUT_GLOB = "attacktheworld_output_*"
SCAN_TIMEOUT_SECONDS = int(os.getenv("ATTACKTHEWORLD_UI_TIMEOUT_SECONDS", "5400"))
MAX_STDOUT_CHARS = 60000
MAX_LOG_CHARS = 24000

TOOL_PATTERNS: Dict[str, List[str]] = {
    "spiderfoot": ["spiderfoot_*.log"],
    "sherlock": ["sherlock_*.log", "sherlock_*.txt"],
    "maigret": ["maigret_*.log"],
    "sylva": ["sylva_*.log"],
    "holehe": ["holehe_*.log"],
    "numspy": ["numspy_*.log"],
    "nmap": ["nmap_*.log"],
    "theHarvester": ["theharvester_*.log"],
    "subfinder": ["subfinder_*.log"],
    "amass": ["amass_*.log"],
    "dig": ["dig_*.log"],
    "webprobe": ["webprobe_*.log"],
    "whois": ["whois_*.log"],
    "metasploit": ["metasploit_search_*.log"],
    "osm": ["osm_*.json", "osm_*_summary.json"],
}

TOOL_ENV_FLAGS = {
    "spiderfoot": "ENABLE_SPIDERFOOT",
    "sherlock": "ENABLE_SHERLOCK",
    "maigret": "ENABLE_MAIGRET",
    "sylva": "ENABLE_SYLVA",
    "holehe": "ENABLE_HOLEHE",
    "numspy": "ENABLE_NUMSPY",
    "nmap": "ENABLE_NMAP",
    "theHarvester": "ENABLE_THEHARVESTER",
    "subfinder": "ENABLE_SUBFINDER",
    "amass": "ENABLE_AMASS",
    "dig": "ENABLE_DIG",
    "webprobe": "ENABLE_WEB_PROBE",
    "whois": "ENABLE_WHOIS",
    "metasploit": "ENABLE_METASPLOIT",
    "osm": "ENABLE_OSM",
}

TOOL_COMMANDS = {
    "sherlock": "sherlock",
    "maigret": "maigret",
    "sylva": "sylva",
    "holehe": "holehe",
    "nmap": "nmap",
    "theHarvester": "theHarvester",
    "subfinder": "subfinder",
    "amass": "amass",
    "dig": "dig",
    "whois": "whois",
    "metasploit": "msfconsole",
}


def repo_owner_home() -> Optional[Path]:
    parts = REPO_DIR.parts
    if len(parts) >= 3 and parts[1] == "home":
        return Path("/", parts[1], parts[2])
    return None


def unique_paths(values: List[str]) -> List[str]:
    seen = set()
    ordered: List[str] = []
    for value in values:
        if value and value not in seen:
            seen.add(value)
            ordered.append(value)
    return ordered


def build_path_env() -> str:
    paths = [str(REPO_DIR / "venv" / "bin")]
    owner_home = repo_owner_home()
    if owner_home:
        paths.append(str(owner_home / ".local" / "bin"))
    current_home = Path.home()
    if current_home:
        paths.append(str(current_home / ".local" / "bin"))
    paths.extend(os.environ.get("PATH", "").split(os.pathsep))
    return os.pathsep.join(unique_paths(paths))


def resolve_command(tool: str) -> Optional[str]:
    return shutil.which(tool, path=build_path_env())


def python_has_module(module_name: str) -> bool:
    return importlib.util.find_spec(module_name) is not None


def normalize_list(values: List[str]) -> List[str]:
    return [value.strip() for value in values if value and value.strip()]


def normalize_space_separated(value: str) -> str:
    return " ".join((value or "").split())


def join_space(values: List[str]) -> str:
    return " ".join(normalize_list(values))


def join_semicolon(values: List[str]) -> str:
    return ";".join(normalize_list(values))


def latest_run_dir() -> Optional[Path]:
    candidates = [path for path in REPO_DIR.glob(OUTPUT_GLOB) if path.is_dir()]
    if not candidates:
        return None
    return max(candidates, key=lambda path: path.stat().st_mtime)


def find_run_dir(run_name: str) -> Path:
    run_dir = (REPO_DIR / run_name).resolve()
    if not run_dir.is_dir() or run_dir.parent != REPO_DIR.resolve() or not run_dir.name.startswith("attacktheworld_output_"):
        raise HTTPException(status_code=404, detail="Run directory not found")
    return run_dir


def resolve_run_file(run_dir: Path, relative_path: str) -> Path:
    candidate = (run_dir / relative_path).resolve()
    if not candidate.is_file() or run_dir.resolve() not in candidate.parents:
        raise HTTPException(status_code=404, detail="Run file not found")
    return candidate


def frontend_index_file() -> Path:
    index_path = FRONTEND_DIST / "index.html"
    if not index_path.is_file():
        raise HTTPException(status_code=404, detail="Frontend build not found")
    return index_path


def read_text_limited(path: Path, max_chars: int = MAX_LOG_CHARS) -> str:
    text = path.read_text(encoding="utf-8", errors="ignore")
    if len(text) <= max_chars:
        return text
    remaining = len(text) - max_chars
    return f"{text[:max_chars]}\n\n... truncated {remaining} characters ..."


def make_file_item(run_dir: Path, path: Path) -> "RunFile":
    relative = path.relative_to(run_dir).as_posix()
    return RunFile(name=relative, url=f"/api/runs/{run_dir.name}/files/{relative}")


def gather_files(run_dir: Path, patterns: List[str]) -> List[Path]:
    matched: List[Path] = []
    for pattern in patterns:
        matched.extend(run_dir.glob(pattern))
    unique = sorted({path.resolve() for path in matched})
    return [Path(path) for path in unique if Path(path).is_file()]


def collect_tool_result(run_dir: Path, tool: str) -> "ToolResult":
    files = gather_files(run_dir, TOOL_PATTERNS.get(tool, []))
    file_items = [make_file_item(run_dir, path) for path in files]

    if not files:
        return ToolResult(
            tool=tool,
            status="skipped",
            output="No output files were generated for this tool in this run.",
            duration=0,
            files=file_items,
        )

    chunks = []
    for path in files[:6]:
        chunks.append(f"[{path.name}]\n{read_text_limited(path)}")

    return ToolResult(
        tool=tool,
        status="success",
        output="\n\n".join(chunks),
        duration=0,
        files=file_items,
    )


def build_run_response(run_dir: Path, stdout: str = "", stderr: str = "", selected_tools: Optional[List[str]] = None) -> "ScanResponse":
    summary_path = run_dir / "intel_summary.txt"
    summary = read_text_limited(summary_path, 40000) if summary_path.is_file() else "No condensed summary found."

    primary_files = []
    for name in ("intel_summary.txt", "intel_counts.tsv", "intel_indicators.tsv"):
        path = run_dir / name
        if path.is_file():
            primary_files.append(make_file_item(run_dir, path))

    list_files = []
    lists_dir = run_dir / "lists"
    if lists_dir.is_dir():
        for path in sorted(lists_dir.glob("*")):
            if path.is_file():
                list_files.append(make_file_item(run_dir, path))

    tools = selected_tools or list(TOOL_PATTERNS.keys())
    results = [collect_tool_result(run_dir, tool) for tool in tools]

    return ScanResponse(
        scan_id=run_dir.name,
        timestamp=datetime.fromtimestamp(run_dir.stat().st_mtime).isoformat(),
        output_dir=str(run_dir),
        summary=summary,
        stdout=stdout[:MAX_STDOUT_CHARS],
        stderr=stderr[:MAX_STDOUT_CHARS],
        files=primary_files,
        list_files=list_files,
        results=results,
    )


def build_script_input(data: "ScanRequest") -> str:
    lines = [
        join_space(data.firstName),
        join_space(data.lastName),
        normalize_space_separated(data.domains),
        join_space(data.usernames),
        join_semicolon(data.addresses),
        join_space(data.licensePlates),
        join_space(data.familyFirstNames),
        join_space(data.familyLastNames),
        join_space(data.familyRelationships),
        normalize_space_separated(data.ipv4Addresses),
        normalize_space_separated(data.ipv6Addresses),
        normalize_space_separated(data.hostnames),
        normalize_space_separated(data.subnets),
        normalize_space_separated(data.bitcoinAddresses),
        normalize_space_separated(data.emails),
        normalize_space_separated(data.phoneNumbers),
        normalize_space_separated(data.asns),
    ]
    return "\n".join(lines) + "\n"


def build_scan_env(selected_tools: List[str]) -> Dict[str, str]:
    selected = set(selected_tools)
    env = os.environ.copy()
    env["PATH"] = build_path_env()
    env["PHONE_REGION"] = "US"
    env["MAX_PARALLEL_JOBS"] = os.getenv("ATTACKTHEWORLD_MAX_PARALLEL_JOBS", "13")
    env["DISCOVERED_IP_NMAP"] = "1" if "nmap" in selected else "0"
    env["DOMAIN_ENUM_MODE"] = "deep" if "amass" in selected else "clean"
    for tool, flag in TOOL_ENV_FLAGS.items():
        env[flag] = "1" if tool in selected else "0"
    return env


class RunFile(BaseModel):
    name: str
    url: str


class ToolResult(BaseModel):
    tool: str
    status: str
    output: str
    error: Optional[str] = None
    duration: float
    files: List[RunFile] = Field(default_factory=list)


class ScanResponse(BaseModel):
    scan_id: str
    timestamp: str
    output_dir: str
    summary: str
    stdout: str
    stderr: str
    files: List[RunFile]
    list_files: List[RunFile]
    results: List[ToolResult]


class ScanRequest(BaseModel):
    firstName: List[str] = Field(default_factory=list)
    lastName: List[str] = Field(default_factory=list)
    domains: str = ""
    usernames: List[str] = Field(default_factory=list)
    addresses: List[str] = Field(default_factory=list)
    licensePlates: List[str] = Field(default_factory=list)
    familyFirstNames: List[str] = Field(default_factory=list)
    familyLastNames: List[str] = Field(default_factory=list)
    familyRelationships: List[str] = Field(default_factory=list)
    ipv4Addresses: str = ""
    ipv6Addresses: str = ""
    hostnames: str = ""
    subnets: str = ""
    bitcoinAddresses: str = ""
    emails: str = ""
    phoneNumbers: str = ""
    asns: str = ""
    selectedTools: List[str] = Field(default_factory=list)


app = FastAPI(title="AttackTheWorld Local UI")
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://127.0.0.1",
        "http://localhost",
        "http://127.0.0.1:5173",
        "http://localhost:5173",
        "http://[::1]:5173",
        "http://127.0.0.1:5174",
        "http://localhost:5174",
        "http://[::1]:5174",
        "http://127.0.0.1:8000",
        "http://localhost:8000",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/api/health")
async def health() -> Dict[str, str]:
    return {"status": "running", "service": "attacktheworld-ui"}


@app.get("/api/tools/check")
async def check_tools() -> Dict[str, object]:
    tools = {
        "spiderfoot": SCRIPT_PATH.is_file() and VENV_PYTHON.is_file() and (REPO_DIR / "sf.py").is_file(),
        "sherlock": resolve_command("sherlock") is not None,
        "maigret": resolve_command("maigret") is not None,
        "sylva": resolve_command("sylva") is not None,
        "holehe": resolve_command("holehe") is not None,
        "numspy": python_has_module("numspy") or python_has_module("Numspy"),
        "nmap": resolve_command("nmap") is not None,
        "theHarvester": resolve_command("theHarvester") is not None,
        "subfinder": resolve_command("subfinder") is not None,
        "amass": resolve_command("amass") is not None,
        "dig": resolve_command("dig") is not None,
        "webprobe": resolve_command("curl") is not None,
        "whois": resolve_command("whois") is not None,
        "metasploit": resolve_command("msfconsole") is not None,
        "osm": resolve_command("curl") is not None and resolve_command("jq") is not None,
    }
    return {"tools": tools, "message": "Tool availability checked"}


@app.get("/api/runs/latest", response_model=ScanResponse)
async def get_latest_run() -> ScanResponse:
    run_dir = latest_run_dir()
    if not run_dir:
        raise HTTPException(status_code=404, detail="No runs found")
    return build_run_response(run_dir)


@app.get("/api/runs/{run_name}", response_model=ScanResponse)
async def get_run(run_name: str) -> ScanResponse:
    return build_run_response(find_run_dir(run_name))


@app.get("/api/runs/{run_name}/files/{file_path:path}")
async def get_run_file(run_name: str, file_path: str) -> FileResponse:
    run_dir = find_run_dir(run_name)
    file_path_obj = resolve_run_file(run_dir, file_path)
    media_type, _ = mimetypes.guess_type(str(file_path_obj))
    return FileResponse(file_path_obj, media_type=media_type or "text/plain")


@app.api_route("/attacktheworld", methods=["GET", "HEAD"])
async def frontend_attacktheworld() -> FileResponse:
    return FileResponse(frontend_index_file())


@app.api_route("/attacktheworld/{path:path}", methods=["GET", "HEAD"])
async def frontend_attacktheworld_path(path: str) -> FileResponse:
    return FileResponse(frontend_index_file())


@app.post("/api/scan", response_model=ScanResponse)
async def run_scan(data: ScanRequest) -> ScanResponse:
    if not SCRIPT_PATH.is_file():
        raise HTTPException(status_code=500, detail="attacktheworld script not found")

    selected_tools = [tool for tool in data.selectedTools if tool in TOOL_PATTERNS]
    if not selected_tools:
        raise HTTPException(status_code=400, detail="Select at least one tool")

    process = await asyncio.create_subprocess_exec(
        "bash",
        str(SCRIPT_PATH),
        cwd=str(REPO_DIR),
        env=build_scan_env(selected_tools),
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )

    script_input = build_script_input(data).encode("utf-8")

    try:
        stdout_bytes, stderr_bytes = await asyncio.wait_for(
            process.communicate(script_input),
            timeout=SCAN_TIMEOUT_SECONDS,
        )
    except asyncio.TimeoutError as exc:
        process.kill()
        await process.wait()
        raise HTTPException(status_code=504, detail=f"Scan timed out after {SCAN_TIMEOUT_SECONDS} seconds") from exc

    stdout = stdout_bytes.decode("utf-8", errors="ignore")
    stderr = stderr_bytes.decode("utf-8", errors="ignore")

    output_match = re.search(r"^\[\*\] Output directory: (.+)$", stdout, re.MULTILINE)
    run_dir = Path(output_match.group(1).strip()) if output_match else latest_run_dir()
    if not run_dir or not run_dir.is_dir():
        raise HTTPException(status_code=500, detail="Scan completed but no output directory was found")

    response = build_run_response(run_dir, stdout=stdout, stderr=stderr, selected_tools=selected_tools)

    if process.returncode not in (0, None):
        first_result = ToolResult(
            tool="runtime",
            status="error",
            output=stdout[:MAX_LOG_CHARS],
            error=f"attacktheworld exited with status {process.returncode}",
            duration=0,
        )
        response.results.insert(0, first_result)

    return response


if FRONTEND_DIST.is_dir():
    app.mount("/", StaticFiles(directory=FRONTEND_DIST, html=True), name="frontend")
