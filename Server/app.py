from __future__ import annotations

import gzip
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import threading
import urllib.parse
import urllib.request
import urllib.error
from contextlib import asynccontextmanager
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from pydantic import BaseModel, ConfigDict

APP_VERSION = "3.1.0"
DATA_DIR = Path(os.getenv("DRS_DATA_DIR", "/data"))
DB_PATH = Path(os.getenv("DRS_DB_PATH", str(DATA_DIR / "drs.sqlite3")))
WAZUH_PATH = Path(os.getenv("DRS_WAZUH_PATH", str(DATA_DIR / "wazuh" / "driver-risk-scout.ndjson")))
INGEST_API_KEY = os.getenv("DRS_INGEST_API_KEY", "")
ADMIN_USER = os.getenv("DRS_ADMIN_USER", "admin")
ADMIN_PASSWORD = os.getenv("DRS_ADMIN_PASSWORD", "")
RETENTION_DAYS = int(os.getenv("DRS_RETENTION_DAYS", "90"))
MAX_PAYLOAD_BYTES = int(os.getenv("DRS_MAX_PAYLOAD_BYTES", str(25 * 1024 * 1024)))
ONLINE_ENRICHMENT = os.getenv("DRS_ONLINE_ENRICHMENT", "false").strip().lower() in {"1","true","yes","on"}
ENRICHMENT_TTL_HOURS = int(os.getenv("DRS_ENRICHMENT_TTL_HOURS", "12"))
GITHUB_TOKEN = os.getenv("DRS_GITHUB_TOKEN", "").strip()
NVD_API_KEY = os.getenv("DRS_NVD_API_KEY", "").strip()
ONLINE_TIMEOUT_SECONDS = int(os.getenv("DRS_ONLINE_TIMEOUT_SECONDS", "8"))

DATA_DIR.mkdir(parents=True, exist_ok=True)
DB_PATH.parent.mkdir(parents=True, exist_ok=True)
WAZUH_PATH.parent.mkdir(parents=True, exist_ok=True)

security = HTTPBasic(auto_error=False)
db_lock = threading.Lock()


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat()


def db() -> sqlite3.Connection:
    c = sqlite3.connect(DB_PATH, timeout=30)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA journal_mode=WAL")
    c.execute("PRAGMA foreign_keys=ON")
    return c


def init_db() -> None:
    with db_lock, db() as c:
        c.executescript(
            """
            CREATE TABLE IF NOT EXISTS hosts (
              host_id TEXT PRIMARY KEY,
              computer_name TEXT NOT NULL,
              agent_id TEXT DEFAULT '',
              domain TEXT DEFAULT '',
              site TEXT DEFAULT '',
              tags_json TEXT DEFAULT '[]',
              first_seen TEXT NOT NULL,
              last_seen TEXT NOT NULL,
              os_caption TEXT,
              build_number TEXT,
              tool_version TEXT,
              critical INTEGER DEFAULT 0,
              high INTEGER DEFAULT 0,
              medium INTEGER DEFAULT 0,
              known INTEGER DEFAULT 0,
              suspicious INTEGER DEFAULT 0,
              security_products_json TEXT DEFAULT '[]',
              protection_json TEXT DEFAULT '{}',
              latest_snapshot_id INTEGER
            );
            CREATE TABLE IF NOT EXISTS snapshots (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              host_id TEXT NOT NULL,
              received_at TEXT NOT NULL,
              scan_time TEXT,
              scan_id TEXT,
              payload_sha256 TEXT NOT NULL,
              payload_gzip BLOB NOT NULL,
              FOREIGN KEY(host_id) REFERENCES hosts(host_id)
            );
            CREATE INDEX IF NOT EXISTS idx_snapshots_host_time ON snapshots(host_id, received_at DESC);
            CREATE UNIQUE INDEX IF NOT EXISTS idx_snapshots_host_scan ON snapshots(host_id, scan_id) WHERE scan_id IS NOT NULL AND scan_id <> '';
            CREATE TABLE IF NOT EXISTS findings (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              snapshot_id INTEGER NOT NULL,
              host_id TEXT NOT NULL,
              received_at TEXT NOT NULL,
              priority TEXT,
              classification TEXT,
              driver TEXT,
              path TEXT,
              sha256 TEXT,
              running INTEGER,
              score INTEGER,
              policy_assessment TEXT,
              data_json TEXT NOT NULL,
              FOREIGN KEY(snapshot_id) REFERENCES snapshots(id) ON DELETE CASCADE
            );
            CREATE INDEX IF NOT EXISTS idx_findings_host ON findings(host_id, received_at DESC);
            CREATE INDEX IF NOT EXISTS idx_findings_sha ON findings(sha256);
            CREATE TABLE IF NOT EXISTS driver_inventory (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              snapshot_id INTEGER NOT NULL,
              host_id TEXT NOT NULL,
              received_at TEXT NOT NULL,
              file_name TEXT,
              path TEXT,
              sha256 TEXT,
              state TEXT,
              company TEXT,
              file_version TEXT,
              running INTEGER,
              data_json TEXT NOT NULL,
              FOREIGN KEY(snapshot_id) REFERENCES snapshots(id) ON DELETE CASCADE
            );
            CREATE INDEX IF NOT EXISTS idx_inventory_sha ON driver_inventory(sha256);
            CREATE INDEX IF NOT EXISTS idx_inventory_name ON driver_inventory(file_name);
            CREATE INDEX IF NOT EXISTS idx_inventory_host ON driver_inventory(host_id, received_at DESC);
            CREATE TABLE IF NOT EXISTS changes (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              snapshot_id INTEGER NOT NULL,
              host_id TEXT NOT NULL,
              received_at TEXT NOT NULL,
              change_type TEXT,
              severity TEXT,
              data_json TEXT NOT NULL,
              FOREIGN KEY(snapshot_id) REFERENCES snapshots(id) ON DELETE CASCADE
            );
            CREATE INDEX IF NOT EXISTS idx_changes_host ON changes(host_id, received_at DESC);
            CREATE TABLE IF NOT EXISTS enrichment_cache (
              evidence_key TEXT PRIMARY KEY,
              created_at TEXT NOT NULL,
              data_json TEXT NOT NULL
            );
            """
        )
        # Lightweight forward-compatible migrations for existing 2.x SQLite files.
        existing = {row[1] for row in c.execute("PRAGMA table_info(hosts)").fetchall()}
        for column, ddl in {
            "agent_id": "TEXT DEFAULT ''",
            "domain": "TEXT DEFAULT ''",
            "site": "TEXT DEFAULT ''",
            "tags_json": "TEXT DEFAULT '[]'",
        }.items():
            if column not in existing:
                c.execute(f"ALTER TABLE hosts ADD COLUMN {column} {ddl}")


@asynccontextmanager
async def lifespan(_: FastAPI):
    init_db()
    yield


app = FastAPI(title="DriverRiskScout Collector", version=APP_VERSION, lifespan=lifespan)


class IngestPayload(BaseModel):
    model_config = ConfigDict(extra="allow")
    schema_version: str
    report: dict[str, Any]
    wazuh_events: list[dict[str, Any]] = []
    inventory: list[dict[str, Any]] | None = None
    provenance: list[dict[str, Any]] | None = None


def require_ingest_key(x_drs_api_key: str | None = Header(default=None)) -> None:
    if not INGEST_API_KEY:
        raise HTTPException(503, "Collector ingest API key is not configured.")
    if not x_drs_api_key or not hmac.compare_digest(x_drs_api_key, INGEST_API_KEY):
        raise HTTPException(401, "Invalid ingest API key.")


def require_admin(credentials: HTTPBasicCredentials | None = Depends(security)) -> str:
    if not ADMIN_PASSWORD:
        raise HTTPException(503, "Dashboard administrator password is not configured.")
    if credentials is None:
        raise HTTPException(401, "Authentication required.", headers={"WWW-Authenticate": "Basic"})
    user_ok = hmac.compare_digest(credentials.username.encode(), ADMIN_USER.encode())
    pass_ok = hmac.compare_digest(credentials.password.encode(), ADMIN_PASSWORD.encode())
    if not (user_ok and pass_ok):
        raise HTTPException(401, "Invalid credentials.", headers={"WWW-Authenticate": "Basic"})
    return credentials.username


def host_id_for(name: str, agent_id: str = '') -> str:
    stable = agent_id.strip().lower() if agent_id else name.strip().lower()
    return hashlib.sha256(stable.encode('utf-8')).hexdigest()[:32]


def append_wazuh(events: list[dict[str, Any]]) -> None:
    if not events:
        return
    with WAZUH_PATH.open("a", encoding="utf-8") as f:
        for event in events:
            f.write(json.dumps(event, separators=(",", ":"), ensure_ascii=False) + "\n")



def parse_iso(value: str) -> datetime | None:
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except Exception:
        return None


def fetch_json(url: str, headers: dict[str, str] | None = None) -> Any:
    req_headers = {
        "User-Agent": f"DriverRiskScout-Collector/{APP_VERSION}",
        "Accept": "application/json",
    }
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, headers=req_headers, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=ONLINE_TIMEOUT_SECONDS) as response:
            raw = response.read()
            return json.loads(raw.decode("utf-8"))
    except urllib.error.HTTPError as exc:
        body = ""
        try:
            body = exc.read(1024).decode("utf-8", "replace")
        except Exception:
            pass
        raise RuntimeError(f"HTTP {exc.code} for {url}: {body[:300]}") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"Network error for {url}: {exc.reason}") from exc


def extract_cves(finding: dict[str, Any]) -> list[str]:
    candidates: list[str] = []
    raw = finding.get("CVEList")
    if isinstance(raw, list):
        candidates.extend(str(x) for x in raw)
    candidates.extend(re.split(r"[,;|\s]+", str(finding.get("CVEs") or "")))
    out: list[str] = []
    for value in candidates:
        v = value.strip().upper()
        if re.fullmatch(r"CVE-\d{4}-\d{4,}", v) and v not in out:
            out.append(v)
    return out


def evidence_cache_key(finding: dict[str, Any]) -> str:
    material = "|".join([
        str(finding.get("SHA256") or "").lower(),
        str(finding.get("FileName") or "").lower(),
        ",".join(extract_cves(finding)),
    ])
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def github_headers() -> dict[str, str]:
    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if GITHUB_TOKEN:
        headers["Authorization"] = f"Bearer {GITHUB_TOKEN}"
    return headers


def github_get(path: str, params: dict[str, Any]) -> Any:
    query = urllib.parse.urlencode(params)
    return fetch_json(f"https://api.github.com{path}?{query}", headers=github_headers())


def add_unique_result(target: list[dict[str, Any]], item: dict[str, Any], key: str = "url") -> None:
    value = str(item.get(key) or "")
    if not value:
        target.append(item)
        return
    if any(str(existing.get(key) or "") == value for existing in target):
        return
    target.append(item)


def fetch_github_enrichment(finding: dict[str, Any]) -> dict[str, Any]:
    name = str(finding.get("FileName") or "").strip()
    sha = str(finding.get("SHA256") or "").strip()
    cves = extract_cves(finding)

    result: dict[str, Any] = {
        "token_configured": bool(GITHUB_TOKEN),
        "repositories": [],
        "issues": [],
        "code": [],
        "advisories": [],
        "errors": [],
    }

    research_queries: list[str] = []
    if name:
        research_queries.append(f'"{name}"')
    research_queries.extend(cves[:2])

    for query in research_queries[:3]:
        try:
            data = github_get("/search/repositories", {"q": query, "sort": "updated", "order": "desc", "per_page": 5})
            for item in data.get("items", [])[:5]:
                add_unique_result(result["repositories"], {
                    "query": query,
                    "name": item.get("full_name"),
                    "description": item.get("description"),
                    "url": item.get("html_url"),
                    "stars": item.get("stargazers_count"),
                    "updated_at": item.get("updated_at"),
                })
        except Exception as exc:
            result["errors"].append(f"repository search {query}: {exc}")

        try:
            data = github_get("/search/issues", {"q": f"{query} in:title,body", "sort": "updated", "order": "desc", "per_page": 5})
            for item in data.get("items", [])[:5]:
                repo_url = str(item.get("repository_url") or "")
                add_unique_result(result["issues"], {
                    "query": query,
                    "title": item.get("title"),
                    "url": item.get("html_url"),
                    "state": item.get("state"),
                    "updated_at": item.get("updated_at"),
                    "repository_api_url": repo_url,
                })
        except Exception as exc:
            result["errors"].append(f"issue search {query}: {exc}")

    # GitHub code search is the strongest way to find exact hashes/filenames in public research
    # repositories, but GitHub may require authentication and applies stricter rate limits.
    if GITHUB_TOKEN:
        code_queries: list[str] = []
        if sha:
            code_queries.append(f'"{sha}"')
        if name:
            code_queries.append(f'"{name}"')
        for query in code_queries[:2]:
            try:
                data = github_get("/search/code", {"q": query, "per_page": 5})
                for item in data.get("items", [])[:5]:
                    repo = item.get("repository") or {}
                    add_unique_result(result["code"], {
                        "query": query,
                        "name": item.get("name"),
                        "path": item.get("path"),
                        "repository": repo.get("full_name"),
                        "url": item.get("html_url"),
                    })
            except Exception as exc:
                result["errors"].append(f"code search {query}: {exc}")
        # Metasploit-specific public research lookup; references only, never downloaded/executed.
        metasploit_queries = []
        if name:
            metasploit_queries.append(f'"{name}" repo:rapid7/metasploit-framework')
        metasploit_queries.extend(f'{cve} repo:rapid7/metasploit-framework' for cve in cves[:2])
        for query in metasploit_queries[:3]:
            try:
                data = github_get("/search/code", {"q": query, "per_page": 5})
                for item in data.get("items", [])[:5]:
                    repo = item.get("repository") or {}
                    add_unique_result(result["code"], {
                        "query": query,
                        "name": item.get("name"),
                        "path": item.get("path"),
                        "repository": repo.get("full_name"),
                        "url": item.get("html_url"),
                    })
            except Exception as exc:
                result["errors"].append(f"Metasploit code search {query}: {exc}")
    else:
        result["errors"].append("GitHub code search skipped: DRS_GITHUB_TOKEN is not configured.")

    for cve in cves[:10]:
        try:
            data = github_get("/advisories", {"cve_id": cve, "per_page": 10})
            for item in (data if isinstance(data, list) else []):
                add_unique_result(result["advisories"], {
                    "cve": cve,
                    "ghsa_id": item.get("ghsa_id"),
                    "summary": item.get("summary"),
                    "severity": item.get("severity"),
                    "url": item.get("html_url"),
                    "published_at": item.get("published_at"),
                })
        except Exception as exc:
            result["errors"].append(f"advisory lookup {cve}: {exc}")

    return result


def nvd_metric(cve: dict[str, Any]) -> dict[str, Any]:
    metrics = cve.get("metrics") or {}
    order = ["cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]
    for key in order:
        values = metrics.get(key) or []
        if not values:
            continue
        # Prefer NVD primary where available.
        metric = next((x for x in values if str(x.get("type") or "").lower() == "primary"), values[0])
        data = metric.get("cvssData") or {}
        return {
            "version": data.get("version"),
            "score": data.get("baseScore"),
            "severity": data.get("baseSeverity") or metric.get("baseSeverity"),
            "vector": data.get("vectorString"),
        }
    return {}


def fetch_nvd_enrichment(finding: dict[str, Any]) -> dict[str, Any]:
    cves = extract_cves(finding)
    result: dict[str, Any] = {"records": [], "errors": []}
    if not cves:
        return result
    headers: dict[str, str] = {}
    if NVD_API_KEY:
        headers["apiKey"] = NVD_API_KEY
    try:
        params = urllib.parse.urlencode({"cveIds": ",".join(cves[:100])})
        data = fetch_json(f"https://services.nvd.nist.gov/rest/json/cves/2.0?{params}", headers=headers)
        for wrapper in data.get("vulnerabilities", []):
            cve = wrapper.get("cve") or {}
            descriptions = cve.get("descriptions") or []
            description = next((x.get("value") for x in descriptions if x.get("lang") == "en"), "")
            weaknesses: list[str] = []
            for block in cve.get("weaknesses") or []:
                for desc in block.get("description") or []:
                    value = str(desc.get("value") or "")
                    if value and value not in weaknesses:
                        weaknesses.append(value)
            result["records"].append({
                "cve": cve.get("id"),
                "status": cve.get("vulnStatus"),
                "published": cve.get("published"),
                "last_modified": cve.get("lastModified"),
                "description": description,
                "cvss": nvd_metric(cve),
                "weaknesses": weaknesses,
                "kev": bool(cve.get("cisaExploitAdd")),
                "cisa_exploit_add": cve.get("cisaExploitAdd"),
                "cisa_action_due": cve.get("cisaActionDue"),
                "cisa_required_action": cve.get("cisaRequiredAction"),
                "cisa_vulnerability_name": cve.get("cisaVulnerabilityName"),
                "url": f"https://nvd.nist.gov/vuln/detail/{urllib.parse.quote(str(cve.get('id') or ''))}",
            })
    except Exception as exc:
        result["errors"].append(str(exc))
    return result


def get_online_enrichment(finding: dict[str, Any], refresh: bool = False) -> dict[str, Any]:
    key = evidence_cache_key(finding)
    now = datetime.now(timezone.utc)

    if not refresh:
        with db() as c:
            row = c.execute("SELECT created_at,data_json FROM enrichment_cache WHERE evidence_key=?", (key,)).fetchone()
            if row:
                created = parse_iso(str(row["created_at"]))
                if created and now - created < timedelta(hours=max(1, ENRICHMENT_TTL_HOURS)):
                    try:
                        data = json.loads(row["data_json"])
                        data["cache"] = "hit"
                        return data
                    except Exception:
                        pass

    if not ONLINE_ENRICHMENT:
        return {
            "enabled": False,
            "cache": "none",
            "message": "Online enrichment is disabled. Set DRS_ONLINE_ENRICHMENT=true on the Collector to enable GitHub/NVD lookups.",
        }

    data: dict[str, Any] = {
        "enabled": True,
        "cache": "refresh",
        "retrieved_at": utcnow(),
        "github": fetch_github_enrichment(finding),
        "nvd": fetch_nvd_enrichment(finding),
    }
    with db_lock, db() as c:
        c.execute(
            """INSERT INTO enrichment_cache(evidence_key,created_at,data_json) VALUES(?,?,?)
               ON CONFLICT(evidence_key) DO UPDATE SET created_at=excluded.created_at,data_json=excluded.data_json""",
            (key, utcnow(), json.dumps(data, ensure_ascii=False)),
        )
    return data


def latest_report_for_host(c: sqlite3.Connection, host_id: str) -> dict[str, Any]:
    row = c.execute(
        """SELECT s.payload_gzip FROM snapshots s
           JOIN hosts h ON h.latest_snapshot_id=s.id
           WHERE h.host_id=?""",
        (host_id,),
    ).fetchone()
    if not row:
        return {}
    try:
        payload=json.loads(gzip.decompress(row["payload_gzip"]).decode("utf-8"))
        return payload.get("report") or {}
    except Exception:
        return {}


def latest_reports(c: sqlite3.Connection) -> dict[str, dict[str, Any]]:
    rows=c.execute("SELECT host_id FROM hosts WHERE latest_snapshot_id IS NOT NULL").fetchall()
    return {str(r["host_id"]): latest_report_for_host(c,str(r["host_id"])) for r in rows}


def remediation_tracking_rows(c: sqlite3.Connection) -> list[dict[str, Any]]:
    latest_ids={str(r["host_id"]): int(r["latest_snapshot_id"]) for r in c.execute("SELECT host_id,latest_snapshot_id FROM hosts WHERE latest_snapshot_id IS NOT NULL")}
    all_rows=c.execute(
        """SELECT f.host_id,h.computer_name,f.sha256,f.driver,
                  MIN(f.received_at) first_seen,MAX(f.received_at) last_seen,
                  MAX(CASE WHEN f.snapshot_id=h.latest_snapshot_id THEN 1 ELSE 0 END) AS is_open,
                  MAX(f.score) max_score,MAX(f.priority) priority
           FROM findings f JOIN hosts h ON h.host_id=f.host_id
           GROUP BY f.host_id,f.sha256,f.driver
           ORDER BY is_open DESC,max_score DESC,last_seen DESC"""
    ).fetchall()
    return [dict(r) for r in all_rows]


def fleet_package_drift_rows(c: sqlite3.Connection) -> list[dict[str, Any]]:
    hosts={str(r["host_id"]): dict(r) for r in c.execute("SELECT host_id,computer_name,site FROM hosts WHERE latest_snapshot_id IS NOT NULL").fetchall()}
    reports=latest_reports(c)
    groups: dict[str, dict[str, Any]]={}
    for host_id, report in reports.items():
        pkg=((report.get("package_intelligence") or {}).get("packages") or [])
        host=hosts.get(host_id,{})
        for p in pkg:
            identity=str(p.get("PackageIdentity") or "").strip().lower()
            if not identity:
                identity="|".join([
                    str(p.get("OriginalName") or "").lower(),
                    str(p.get("ProviderName") or "").lower(),
                    str(p.get("ClassName") or "").lower(),
                ])
            if not identity:
                continue
            g=groups.setdefault(identity,{
                "PackageIdentity":identity,
                "OriginalName":str(p.get("OriginalName") or ""),
                "ProviderName":str(p.get("ProviderName") or ""),
                "ClassName":str(p.get("ClassName") or ""),
                "Hosts":set(),"Versions":set(),"Fingerprints":set(),
                "VersionFingerprints":{},"PublishedNames":set(),
                "TrustIssues":0,"UnusedHosts":0,"HighExposureHosts":0,
                "Observations":[],
            })
            version=str(p.get("DriverVersion") or "")
            fingerprint=str(p.get("PackageFingerprint") or "")
            g["Hosts"].add(str(host.get("computer_name") or host_id))
            if version:
                g["Versions"].add(version)
            if fingerprint:
                g["Fingerprints"].add(fingerprint)
                g["VersionFingerprints"].setdefault(version,set()).add(fingerprint)
            if p.get("PublishedName"):
                g["PublishedNames"].add(str(p.get("PublishedName")))
            if str(p.get("TrustStatus") or "") in {"CatalogMissing","CatalogSignatureIssue","CatalogMembershipFailure"}:
                g["TrustIssues"]+=1
            if bool(p.get("Unused")):
                g["UnusedHosts"]+=1
            if int(p.get("HardwareExposureScore") or 0) >= 60:
                g["HighExposureHosts"]+=1
            g["Observations"].append({
                "host_id":host_id,"computer_name":str(host.get("computer_name") or host_id),
                "site":str(host.get("site") or ""),"published_name":str(p.get("PublishedName") or ""),
                "version":version,"fingerprint":fingerprint,"fingerprint_completeness":str(p.get("FingerprintCompleteness") or ""),
                "trust_status":str(p.get("TrustStatus") or ""),"devices":int(p.get("DevicesCount") or 0),
                "hardware_exposure":int(p.get("HardwareExposureScore") or 0),
            })
    rows=[]
    for g in groups.values():
        raw_same_version_drift=any(len(v)>1 for v in g["VersionFingerprints"].values())
        same_version_drift=False
        for version in g["Versions"]:
            obs=[o for o in g["Observations"] if o["version"]==version and o["fingerprint"]]
            fps={o["fingerprint"] for o in obs}
            completeness={o["fingerprint_completeness"] for o in obs if o["fingerprint_completeness"]}
            if len(fps)>1 and len(completeness)==1 and "MetadataOnly" not in completeness:
                same_version_drift=True
                break
        drift=len(g["Fingerprints"])>1
        rows.append({
            "PackageIdentity":g["PackageIdentity"],"OriginalName":g["OriginalName"],
            "ProviderName":g["ProviderName"],"ClassName":g["ClassName"],
            "Hosts":sorted(g["Hosts"]),"HostCount":len(g["Hosts"]),
            "Versions":sorted(g["Versions"]),"VersionCount":len(g["Versions"]),
            "Fingerprints":sorted(g["Fingerprints"]),"FingerprintCount":len(g["Fingerprints"]),
            "PublishedNames":sorted(g["PublishedNames"]),
            "Drift":drift,
            "SameVersionDifferentFingerprint":same_version_drift,
            "RawSameVersionFingerprintDifference":raw_same_version_drift,
            "DriftConfidence":"High" if same_version_drift else ("Medium" if drift else "None"),
            "TrustIssues":g["TrustIssues"],"UnusedHosts":g["UnusedHosts"],
            "HighExposureHosts":g["HighExposureHosts"],"Observations":g["Observations"],
        })
    return sorted(rows,key=lambda x:(not x["SameVersionDifferentFingerprint"],not x["Drift"],-x["TrustIssues"],-x["HostCount"],x["OriginalName"].lower()))


def cleanup_retention(c: sqlite3.Connection) -> None:
    cutoff = (datetime.now(timezone.utc) - timedelta(days=max(1, RETENTION_DAYS))).isoformat()
    c.execute("DELETE FROM snapshots WHERE received_at < ?", (cutoff,))


@app.get("/api/v1/health")
def health() -> dict[str, Any]:
    return {"status": "ok", "version": APP_VERSION, "time": utcnow()}


@app.post("/api/v1/ingest", dependencies=[Depends(require_ingest_key)])
async def ingest(request: Request) -> dict[str, Any]:
    raw = await request.body()
    if len(raw) > MAX_PAYLOAD_BYTES:
        raise HTTPException(413, f"Payload exceeds {MAX_PAYLOAD_BYTES} bytes.")
    try:
        payload = IngestPayload.model_validate_json(raw)
    except Exception as exc:
        raise HTTPException(400, f"Invalid DriverRiskScout payload: {exc}") from exc

    report = payload.report
    host = report.get("host") or {}
    stats = report.get("statistics") or {}
    tool = report.get("tool") or {}
    name = str(host.get("computer_name") or "").strip()
    if not name:
        raise HTTPException(400, "report.host.computer_name is required.")
    agent_id = str(host.get('agent_id') or '').strip()
    hid = host_id_for(name, agent_id)
    received = utcnow()
    digest = hashlib.sha256(raw).hexdigest()
    compressed = gzip.compress(raw, compresslevel=6)
    security_products = ((report.get("security_products") or {}).get("products") or [])
    domain = str(host.get('domain') or '')
    site = str(host.get('site') or '')
    tags = host.get('tags') or []
    protection = report.get("protection") or {}

    scan_id = str(report.get("scan_id") or "")
    with db_lock, db() as c:
        if scan_id:
            existing_snapshot = c.execute("SELECT id,payload_sha256 FROM snapshots WHERE host_id=? AND scan_id=?", (hid, scan_id)).fetchone()
            if existing_snapshot:
                return {"accepted": True, "duplicate": True, "host_id": hid, "snapshot_id": existing_snapshot["id"], "sha256": existing_snapshot["payload_sha256"]}
        current = c.execute("SELECT first_seen FROM hosts WHERE host_id=?", (hid,)).fetchone()
        first_seen = current["first_seen"] if current else received
        c.execute(
            """INSERT INTO hosts(host_id,computer_name,agent_id,domain,site,tags_json,first_seen,last_seen,os_caption,build_number,tool_version,
               critical,high,medium,known,suspicious,security_products_json,protection_json)
               VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
               ON CONFLICT(host_id) DO UPDATE SET
               computer_name=excluded.computer_name,agent_id=excluded.agent_id,domain=excluded.domain,site=excluded.site,tags_json=excluded.tags_json,last_seen=excluded.last_seen,os_caption=excluded.os_caption,
               build_number=excluded.build_number,tool_version=excluded.tool_version,critical=excluded.critical,
               high=excluded.high,medium=excluded.medium,known=excluded.known,suspicious=excluded.suspicious,
               security_products_json=excluded.security_products_json,protection_json=excluded.protection_json""",
            (
                hid, name, agent_id, domain, site, json.dumps(tags, ensure_ascii=False), first_seen, received, str(host.get("os_caption","")), str(host.get("build_number","")),
                str(tool.get("version","")), int(stats.get("critical",0)), int(stats.get("high",0)),
                int(stats.get("medium",0)), int(stats.get("known",0)), int(stats.get("suspicious",0)),
                json.dumps(security_products, ensure_ascii=False), json.dumps(protection, ensure_ascii=False),
            ),
        )
        cur = c.execute(
            "INSERT INTO snapshots(host_id,received_at,scan_time,scan_id,payload_sha256,payload_gzip) VALUES(?,?,?,?,?,?)",
            (hid, received, str(report.get("created_at","")), scan_id, digest, compressed),
        )
        sid = cur.lastrowid
        c.execute("UPDATE hosts SET latest_snapshot_id=? WHERE host_id=?", (sid, hid))

        for f in report.get("findings") or []:
            c.execute(
                """INSERT INTO findings(snapshot_id,host_id,received_at,priority,classification,driver,path,sha256,running,score,policy_assessment,data_json)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    sid,hid,received,str(f.get("Priority","")),str(f.get("Classification","")),
                    str(f.get("FileName","")),str(f.get("Path","")),str(f.get("SHA256","")),
                    1 if f.get("Running") else 0,int(f.get("RemediationScore",0)),
                    str(f.get("PolicyAssessment","")),json.dumps(f,ensure_ascii=False)
                ),
            )
        for item in (payload.inventory or []):
            c.execute(
                """INSERT INTO driver_inventory(snapshot_id,host_id,received_at,file_name,path,sha256,state,company,file_version,running,data_json)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    sid,hid,received,str(item.get("FileName","")),str(item.get("Path","")),str(item.get("SHA256","")),
                    str(item.get("State","")),str(item.get("Company","")),str(item.get("FileVersion","")),
                    1 if str(item.get("Running","")).lower()=="true" or item.get("Running") is True else 0,
                    json.dumps(item,ensure_ascii=False)
                ),
            )
        changes = report.get("changes") or {}
        for ch in (changes.get("driver_changes") or []):
            c.execute(
                "INSERT INTO changes(snapshot_id,host_id,received_at,change_type,severity,data_json) VALUES(?,?,?,?,?,?)",
                (sid,hid,received,str(ch.get("Type","driver_change")),"",json.dumps(ch,ensure_ascii=False)),
            )
        for ch in (changes.get("protection_changes") or []):
            c.execute(
                "INSERT INTO changes(snapshot_id,host_id,received_at,change_type,severity,data_json) VALUES(?,?,?,?,?,?)",
                (sid,hid,received,"protection_changed",str(ch.get("Severity","")),json.dumps(ch,ensure_ascii=False)),
            )
        cleanup_retention(c)

    append_wazuh(payload.wazuh_events)
    return {"accepted": True, "host_id": hid, "snapshot_id": sid, "sha256": digest}


@app.get("/api/v1/hosts")
def api_hosts(_: str = Depends(require_admin)) -> list[dict[str, Any]]:
    with db() as c:
        rows = c.execute("SELECT * FROM hosts ORDER BY critical DESC, high DESC, known DESC, computer_name").fetchall()
        return [dict(r) for r in rows]


@app.get("/api/v1/hosts/{host_id}")
def api_host(host_id: str, _: str = Depends(require_admin)) -> dict[str, Any]:
    with db() as c:
        h = c.execute("SELECT * FROM hosts WHERE host_id=?", (host_id,)).fetchone()
        if not h:
            raise HTTPException(404, "Host not found.")
        findings = c.execute("SELECT * FROM findings WHERE host_id=? ORDER BY received_at DESC,score DESC LIMIT 500",(host_id,)).fetchall()
        changes = c.execute("SELECT * FROM changes WHERE host_id=? ORDER BY received_at DESC LIMIT 500",(host_id,)).fetchall()
        snapshots = c.execute("SELECT id,received_at,scan_time,scan_id,payload_sha256 FROM snapshots WHERE host_id=? ORDER BY received_at DESC LIMIT 100",(host_id,)).fetchall()
        return {"host":dict(h),"findings":[dict(x) for x in findings],"changes":[dict(x) for x in changes],"snapshots":[dict(x) for x in snapshots]}


@app.get("/api/v1/snapshots/{snapshot_id}")
def api_snapshot(snapshot_id: int, _: str = Depends(require_admin)) -> Response:
    with db() as c:
        row = c.execute("SELECT payload_gzip FROM snapshots WHERE id=?", (snapshot_id,)).fetchone()
        if not row:
            raise HTTPException(404, "Snapshot not found.")
        raw = gzip.decompress(row["payload_gzip"])
        return Response(raw, media_type="application/json")



@app.get("/api/v1/fleet/summary")
def api_fleet_summary(_: str = Depends(require_admin)) -> dict[str, Any]:
    with db() as c:
        hosts=[dict(r) for r in c.execute("SELECT * FROM hosts ORDER BY computer_name").fetchall()]
        reports=latest_reports(c)
        top=c.execute(
            """SELECT di.sha256,di.file_name,di.company,COUNT(DISTINCT di.host_id) hosts,
                      COUNT(DISTINCT CASE WHEN di.running=1 THEN di.host_id END) running_hosts
               FROM driver_inventory di JOIN hosts h ON h.host_id=di.host_id
               WHERE di.snapshot_id=h.latest_snapshot_id AND di.sha256<>''
               GROUP BY di.sha256,di.file_name,di.company
               ORDER BY hosts DESC,running_hosts DESC LIMIT 250"""
        ).fetchall()
        comparison=[]
        for h in hosts:
            rep=reports.get(h["host_id"],{})
            stats=rep.get("statistics") or {}
            protection=rep.get("protection") or {}
            comparison.append({
                "host_id":h["host_id"],"computer_name":h["computer_name"],"site":h["site"],
                "os":f"{h['os_caption']} {h['build_number']}",
                "critical":h["critical"],"high":h["high"],"medium":h["medium"],"known":h["known"],
                "kev_findings":int(stats.get("cisa_kev_findings",0) or 0),
                "policy_gaps":int(stats.get("ms_blocklist_coverage_gaps",0) or 0),
                "lineage_alerts":int(stats.get("lineage_vulnerable_history",0) or 0),
                "signer_alerts":int(stats.get("signer_elevated",0) or 0),
                "driver_packages":int(stats.get("driver_packages",0) or 0),
                "unused_packages":int(stats.get("unused_driver_packages",0) or 0),
                "package_trust_issues":int(stats.get("package_trust_issues",0) or 0),
                "device_problems":int(stats.get("device_problems",0) or 0),
                "package_baseline_changes":int(stats.get("package_baseline_changes",0) or 0),
                "high_hardware_exposure":int(stats.get("hardware_exposure_high",0) or 0),
                "remediation_actions":int(stats.get("remediation_actions",0) or 0),
                "hvci":bool(protection.get("HVCIRegistryEnabled")),
                "blocklist":bool(protection.get("VulnerableDriverBlocklistEnabled")),
                "last_seen":h["last_seen"],
            })
        return {"hosts":comparison,"top_drivers":[dict(r) for r in top],"host_count":len(comparison)}


@app.get("/api/v1/fleet/package-drift")
def api_fleet_package_drift(_: str = Depends(require_admin)) -> dict[str, Any]:
    with db() as c:
        rows=fleet_package_drift_rows(c)
    return {
        "packages":rows,
        "package_count":len(rows),
        "drift_count":sum(1 for x in rows if x["Drift"]),
        "same_version_different_fingerprint":sum(1 for x in rows if x["SameVersionDifferentFingerprint"]),
        "trust_issue_groups":sum(1 for x in rows if x["TrustIssues"]>0),
    }


@app.get("/api/v1/remediation")
def api_remediation(_: str = Depends(require_admin)) -> list[dict[str, Any]]:
    with db() as c:
        return remediation_tracking_rows(c)


@app.get("/api/v1/drivers")
def api_drivers(
    sha256: str = "",
    name: str = "",
    host_id: str = "",
    _: str = Depends(require_admin),
) -> list[dict[str, Any]]:
    where=[];args=[]
    if sha256:
        where.append("LOWER(sha256)=LOWER(?)");args.append(sha256.strip())
    if name:
        where.append("LOWER(file_name) LIKE LOWER(?)");args.append(f"%{name.strip()}%")
    if host_id:
        where.append("host_id=?");args.append(host_id)
    sql="""SELECT di.*,h.computer_name,h.site FROM driver_inventory di
           JOIN hosts h ON h.host_id=di.host_id"""
    latest_clause = "di.snapshot_id=h.latest_snapshot_id"
    if where:
        sql += " WHERE " + latest_clause + " AND " + " AND ".join(where)
    else:
        sql += " WHERE " + latest_clause
    sql += " ORDER BY di.received_at DESC LIMIT 2000"
    with db() as c:
        return [dict(x) for x in c.execute(sql,args).fetchall()]


@app.get("/drivers", response_class=HTMLResponse)
def driver_search_page(
    request: Request,
    name: str = "",
    sha256: str = "",
    _: str = Depends(require_admin),
) -> str:
    rows=[]
    if name or sha256:
        where=[];args=[]
        if sha256:
            where.append("LOWER(di.sha256)=LOWER(?)");args.append(sha256.strip())
        if name:
            where.append("LOWER(di.file_name) LIKE LOWER(?)");args.append(f"%{name.strip()}%")
        sql="""SELECT di.*,h.computer_name,h.site FROM driver_inventory di
               JOIN hosts h ON h.host_id=di.host_id WHERE di.snapshot_id=h.latest_snapshot_id AND """+" AND ".join(where)+" ORDER BY di.received_at DESC LIMIT 500"
        with db() as c:
            rows=c.execute(sql,args).fetchall()
    body=""
    for x in rows:
        body += f"<tr><td>{esc(x['computer_name'])}</td><td>{esc(x['site'])}</td><td>{esc(x['file_name'])}</td><td class='small'>{esc(x['path'])}</td><td class='small'>{esc(x['sha256'])}</td><td>{esc(x['state'])}</td><td>{bool(x['running'])}</td><td>{esc(x['company'])}</td><td>{esc(x['file_version'])}</td><td>{esc(x['received_at'])}</td></tr>"
    return f"""<!doctype html><html><head><meta charset="utf-8"><title>Driver Search</title>{CSS}</head><body>
    <p><a href="/">← Overview</a></p><h1>Fleet Driver Search</h1>
    <form method="get"><label>Name <input name="name" value="{esc(name)}"></label>
    <label> SHA-256 <input name="sha256" size="70" value="{esc(sha256)}"></label>
    <button type="submit">Search</button></form>
    <table><tr><th>Host</th><th>Site</th><th>Driver</th><th>Path</th><th>SHA256</th><th>State</th><th>Running</th><th>Vendor</th><th>Version</th><th>Seen</th></tr>{body}</table>
    </body></html>"""



@app.get("/api/v1/findings/{finding_id}")
def api_finding(
    finding_id: int,
    refresh: bool = False,
    _: str = Depends(require_admin),
) -> dict[str, Any]:
    with db() as c:
        row = c.execute(
            """SELECT f.*,h.computer_name,h.site,h.os_caption,h.build_number
               FROM findings f JOIN hosts h ON h.host_id=f.host_id WHERE f.id=?""",
            (finding_id,),
        ).fetchone()
        if not row:
            raise HTTPException(404, "Finding not found.")
    finding = finding_extra(row["data_json"])
    return {
        "finding": dict(row),
        "evidence": finding,
        "online_enrichment": get_online_enrichment(finding, refresh=refresh),
    }


def html_source_rows(sources: Any) -> str:
    rows = ""
    for source in sources if isinstance(sources, list) else []:
        url = esc(source.get("Url") or source.get("url") or "")
        name = esc(source.get("Name") or source.get("name") or "Source")
        kind = esc(source.get("Kind") or source.get("kind") or "")
        trust = esc(source.get("Trust") or source.get("trust") or "")
        query = esc(source.get("Query") or source.get("query") or "")
        link = f'<a target="_blank" rel="noopener noreferrer" href="{url}">{name}</a>' if url else name
        rows += f"<tr><td>{link}</td><td>{kind}</td><td>{trust}</td><td class='small'>{query}</td></tr>"
    return rows


def html_evidence_rows(evidence: Any) -> str:
    rows = ""
    for item in evidence if isinstance(evidence, list) else []:
        rows += (
            f"<tr><td>{esc(item.get('Type',''))}</td><td>{esc(item.get('Source',''))}</td>"
            f"<td>{esc(item.get('Confidence',''))}</td><td>{esc(item.get('Evidence',''))}</td></tr>"
        )
    return rows


def html_exploit_intel(matches: Any) -> str:
    rows = ""
    for item in matches if isinstance(matches, list) else []:
        url = esc(item.get("Url") or item.get("url") or "")
        link = f"<a target='_blank' rel='noopener noreferrer' href='{url}'>open research</a>" if url else ""
        rows += (
            f"<tr><td>{esc(item.get('CVE',''))}</td><td>{esc(item.get('Type',''))}</td>"
            f"<td>{esc(item.get('CVSS',''))}</td><td>{esc(item.get('SourceVerifiedFlag',''))}</td>"
            f"<td class='small'>{esc(item.get('Description',''))}</td>"
            f"<td class='small'>{esc(item.get('Applicability','Affected version/build not established'))}</td><td>{link}</td></tr>"
        )
    if not rows:
        return "<p class='muted'>No bundled exploit-intelligence mapping for this finding.</p>"
    return (
        "<p class='muted'>Bundled records are research mappings. The source Verified flag is source metadata, "
        "not independent DriverRiskScout validation. Filename mappings do not prove the current version/build is vulnerable.</p>"
        "<table><tr><th>CVE</th><th>Type</th><th>CVSS</th><th>Source Verified</th>"
        "<th>Description</th><th>Applicability</th><th>Reference</th></tr>" + rows + "</table>"
    )


def html_commands(commands: Any) -> str:
    body = ""
    for item in commands if isinstance(commands, list) else []:
        body += (
            f"<section class='command'><h3>{esc(item.get('Title',''))}</h3>"
            f"<p>{esc(item.get('Purpose',''))}</p><pre>{esc(item.get('Command',''))}</pre></section>"
        )
    return body


def html_github(online: dict[str, Any]) -> str:
    github = online.get("github") or {}
    if not github:
        return f"<p class='muted'>{esc(online.get('message','No GitHub data available.'))}</p>"
    parts = [
        f"<p>GitHub token configured: <b>{bool(github.get('token_configured'))}</b>. "
        "Repositories/issues/advisories are research leads; they do not prove endpoint exploitability.</p>"
    ]
    repos = github.get("repositories") or []
    if repos:
        rows = ""
        for item in repos:
            rows += (
                f"<tr><td><a target='_blank' rel='noopener noreferrer' href='{esc(item.get('url'))}'>{esc(item.get('name'))}</a></td>"
                f"<td>{esc(item.get('query'))}</td><td>{esc(item.get('stars'))}</td>"
                f"<td>{esc(item.get('updated_at'))}</td><td class='small'>{esc(item.get('description'))}</td></tr>"
            )
        parts.append(f"<h3>Repositories</h3><table><tr><th>Repository</th><th>Query</th><th>Stars</th><th>Updated</th><th>Description</th></tr>{rows}</table>")
    issues = github.get("issues") or []
    if issues:
        rows = ""
        for item in issues:
            rows += (
                f"<tr><td><a target='_blank' rel='noopener noreferrer' href='{esc(item.get('url'))}'>{esc(item.get('title'))}</a></td>"
                f"<td>{esc(item.get('query'))}</td><td>{esc(item.get('state'))}</td><td>{esc(item.get('updated_at'))}</td></tr>"
            )
        parts.append(f"<h3>Issues / pull-request search</h3><table><tr><th>Title</th><th>Query</th><th>State</th><th>Updated</th></tr>{rows}</table>")
    code = github.get("code") or []
    if code:
        rows = ""
        for item in code:
            rows += (
                f"<tr><td><a target='_blank' rel='noopener noreferrer' href='{esc(item.get('url'))}'>{esc(item.get('repository'))}/{esc(item.get('path'))}</a></td>"
                f"<td>{esc(item.get('query'))}</td></tr>"
            )
        parts.append(f"<h3>Exact code search</h3><table><tr><th>Match</th><th>Query</th></tr>{rows}</table>")
    advisories = github.get("advisories") or []
    if advisories:
        rows = ""
        for item in advisories:
            rows += (
                f"<tr><td><a target='_blank' rel='noopener noreferrer' href='{esc(item.get('url'))}'>{esc(item.get('ghsa_id'))}</a></td>"
                f"<td>{esc(item.get('cve'))}</td><td>{esc(item.get('severity'))}</td><td class='small'>{esc(item.get('summary'))}</td></tr>"
            )
        parts.append(f"<h3>GitHub Advisory Database</h3><table><tr><th>GHSA</th><th>CVE</th><th>Severity</th><th>Summary</th></tr>{rows}</table>")
    errors = github.get("errors") or []
    if errors:
        parts.append("<details><summary>GitHub lookup notes/errors</summary><pre>" + esc("\n".join(str(x) for x in errors)) + "</pre></details>")
    if not any((repos, issues, code, advisories)):
        parts.append("<p class='muted'>No live GitHub API matches were returned for the current filename/hash/CVE queries.</p>")
    return "".join(parts)


def html_nvd(online: dict[str, Any]) -> str:
    nvd = online.get("nvd") or {}
    records = nvd.get("records") or []
    if not records:
        errors = nvd.get("errors") or []
        return "<p class='muted'>" + esc("; ".join(str(x) for x in errors) or "No NVD/CVE records returned.") + "</p>"
    rows = ""
    for item in records:
        cvss = item.get("cvss") or {}
        kev = "YES" if item.get("kev") else "NO"
        cisa = ""
        if item.get("kev"):
            cisa = f"Added {item.get('cisa_exploit_add') or ''}; due {item.get('cisa_action_due') or ''}; {item.get('cisa_required_action') or ''}"
        rows += (
            f"<tr><td><a target='_blank' rel='noopener noreferrer' href='{esc(item.get('url'))}'>{esc(item.get('cve'))}</a></td>"
            f"<td>{esc(cvss.get('score'))} {esc(cvss.get('severity'))}</td><td>{kev}</td>"
            f"<td>{esc(', '.join(item.get('weaknesses') or []))}</td><td class='small'>{esc(item.get('description'))}</td>"
            f"<td class='small'>{esc(cisa)}</td></tr>"
        )
    return f"<table><tr><th>CVE</th><th>CVSS</th><th>CISA KEV</th><th>CWE</th><th>Description</th><th>KEV details</th></tr>{rows}</table>"


def html_evidence_graph(finding: dict[str, Any]) -> str:
    rows=[]
    def add(kind: str, label: str, evidence: Any):
        if label or evidence:
            rows.append(f"<tr><td>{esc(kind)}</td><td>{esc(label)}</td><td class='small'>{esc(evidence)}</td></tr>")
    add("Driver", finding.get("FileName",""), finding.get("Path",""))
    add("SHA256", "Exact file hash", finding.get("SHA256",""))
    for cve in finding.get("CVEList") or []:
        add("CVE", str(cve), "Associated vulnerability intelligence")
    if finding.get("LOLDriversEntryId"):
        add("LOLDrivers", "Exact public intelligence", finding.get("LOLDriversEntryId"))
    if finding.get("MicrosoftBlocklistExact"):
        add("Microsoft", "Blocklist exact match", "Exact SHA256")
    if finding.get("CisaKevLive"):
        add("CISA KEV", ", ".join(finding.get("CisaKevCves") or []), "Known exploited vulnerability catalog")
    add("Signer", finding.get("Signer",""), f"Local signer risk: {finding.get('LocalSignerRisk','')}")
    add("Service", finding.get("DriverServices",""), "Driver service registration")
    if finding.get("TimelineEventCount"):
        add("Telemetry", f"{finding.get('TimelineEventCount')} correlated events", f"loads={finding.get('TimelineLoadCount',0)} first={finding.get('FirstObservedLoad','')} last={finding.get('LastObservedLoad','')}")
    if not rows:
        return "<p class='muted'>No evidence graph nodes were available.</p>"
    return "<table><tr><th>Node</th><th>Label</th><th>Evidence</th></tr>"+"".join(rows)+"</table>"


@app.get("/finding/{finding_id}", response_class=HTMLResponse)
def finding_page(
    finding_id: int,
    refresh: bool = False,
    _: str = Depends(require_admin),
) -> str:
    with db() as c:
        row = c.execute(
            """SELECT f.*,h.computer_name,h.site,h.os_caption,h.build_number
               FROM findings f JOIN hosts h ON h.host_id=f.host_id WHERE f.id=?""",
            (finding_id,),
        ).fetchone()
        if not row:
            raise HTTPException(404, "Finding not found.")

    finding = finding_extra(row["data_json"])
    online = get_online_enrichment(finding, refresh=refresh)

    evidence_rows = html_evidence_rows(finding.get("MatchEvidence"))
    source_rows = html_source_rows(finding.get("InvestigationSources"))
    command_html = html_commands(finding.get("SafeValidationCommands"))
    github_html = html_github(online)
    nvd_html = html_nvd(online)
    exploit_intel_html = html_exploit_intel(finding.get("ExploitIntelMatches"))

    return f"""<!doctype html><html><head><meta charset="utf-8"><title>{esc(row['driver'])} Investigation</title>{CSS}</head><body>
    <p><a href="/host/{esc(row['host_id'])}">← {esc(row['computer_name'])}</a> &nbsp; <a href="/">Overview</a></p>
    <h1>Vulnerability Investigation: {esc(row['driver'])}</h1>
    <p class="muted">{esc(row['computer_name'])} / {esc(row['site'])} — {esc(row['os_caption'])} build {esc(row['build_number'])}</p>

    <div class="cards">
      <div class="card"><b>{esc(finding.get('CurrentExploitabilityScore',''))}</b><span>Current exploitability<br>{esc(finding.get('CurrentExploitabilityLevel',''))}</span></div>
      <div class="card"><b>{esc(finding.get('PotentialIfLoadedScore',''))}</b><span>Potential if loaded<br>{esc(finding.get('PotentialIfLoadedLevel',''))}</span></div>
      <div class="card"><b>{esc(finding.get('PrivilegeEscalationScore',''))}</b><span>Privilege escalation</span></div>
      <div class="card"><b>{esc(finding.get('VulnerabilityConfidence',''))}</b><span>Vulnerability confidence</span></div>
      <div class="card"><b>{esc(finding.get('ResearchMaturityScore',0))}</b><span>Research maturity</span></div>
      <div class="card"><b>{esc(finding.get('ExploitIntelMatchCount',0))}</b><span>Exploit-intel mappings</span></div>
    </div>

    <div class="warning"><b>Read-only investigation:</b> {esc(finding.get('InvestigationSafetyNote') or 'No exploit execution, driver loading or IOCTL attack is performed.')}</div>

    <h2>Local evidence</h2>
    <div class="kv">
      <div>Path</div><div class="small">{esc(finding.get('Path'))}</div>
      <div>SHA256</div><div class="small"><code>{esc(finding.get('SHA256'))}</code></div>
      <div>Vendor / version</div><div>{esc(finding.get('Company'))} / {esc(finding.get('FileVersion'))}</div>
      <div>Match class</div><div>{esc(finding.get('Classification'))} — {esc(finding.get('PatchAssessment'))}</div>
      <div>State / running</div><div>{esc(finding.get('State'))} / {esc(finding.get('Running'))}</div>
      <div>Driver service(s)</div><div>{esc(finding.get('DriverServices'))}</div>
      <div>Reachability</div><div>{esc(finding.get('Reachability'))}; low privilege access: {esc(finding.get('LowPrivilegeAccess'))}</div>
      <div>Observed device(s)</div><div>{esc(finding.get('PresentDevices'))}</div>
      <div>Broad device ACL</div><div>{esc(finding.get('BroadDeviceAcl'))}</div>
      <div>Primitive</div><div>{esc(finding.get('Primitive'))}</div>
      <div>Privilege assessment</div><div>{esc(finding.get('PrivilegeEscalationAssessment'))}</div>
      <div>CVE(s)</div><div>{esc(', '.join(finding.get('CVEList') or []))}</div>
      <div>Exploit-intel type(s)</div><div>{esc(', '.join(finding.get('ExploitIntelTypes') or []))}</div>
      <div>Exploit-intel max CVSS</div><div>{esc(finding.get('ExploitIntelMaxCVSS',0))}</div>
      <div>Public PoC/research ref</div><div>{esc(finding.get('HasPublicPoCReference',False))}</div>
      <div>Research maturity</div><div>{esc(finding.get('ResearchMaturityScore',0))} / 100</div>
      <div>Policy assessment</div><div>{esc(finding.get('PolicyAssessment'))} — {esc(finding.get('PolicyReason'))}</div>
    </div>

    <h2>Lab validation telemetry</h2>
    <div class="kv">
      <div>Validation readiness</div><div>{esc(finding.get('LabValidationReadinessScore',''))} / 100</div>
      <div>Runtime status</div><div>{esc(finding.get('RuntimeStatus',''))}</div>
      <div>Registered service state</div><div>{esc(finding.get('RegisteredServiceState',''))}</div>
      <div>Code Integrity matches</div><div>{esc(finding.get('MatchingCodeIntegrityEvents',''))}</div>
      <div>Driver install/service matches</div><div>{esc(finding.get('MatchingDriverInstallEvents',''))}</div>
      <div>Sysmon driver-load matches</div><div>{esc(finding.get('MatchingSysmonDriverLoadEvents',''))}</div>
      <div>Block evidence</div><div>{esc(finding.get('BlockEvidence',''))} ({esc(finding.get('BlockEvidenceConfidence',''))})</div>
    </div>
    <p class="muted">{esc(finding.get('SafeConclusion',''))}</p>

    <h2>Evidence chain</h2>
    <table><tr><th>Match type</th><th>Source</th><th>Confidence</th><th>Evidence</th></tr>{evidence_rows}</table>

    <h2>Bundled exploit intelligence</h2>
    {exploit_intel_html}

    <h2>Source links</h2>
    <p class="muted">Exact hash evidence outranks filename-only or heuristic hits. GitHub research is secondary evidence and is never used alone to declare a driver exploitable.</p>
    <table><tr><th>Source</th><th>Type</th><th>Trust / purpose</th><th>Query</th></tr>{source_rows}</table>

    <h2>Live GitHub research</h2>
    <p><a href="/finding/{finding_id}?refresh=true">Refresh online sources</a> &nbsp; Cache: {esc(online.get('cache','none'))}</p>
    {github_html}

    <h2>NVD / CISA KEV enrichment</h2>
    {nvd_html}

    <h2>Assessment</h2>
    <p>{esc(finding.get('InvestigationConclusion'))}</p>
    <p><b>Exploitability rationale:</b> {esc(finding.get('ExploitabilityWhy'))}</p>
    <p><b>Recommended remediation:</b> {esc(finding.get('RecommendedAction'))}</p>

    <h2>Evidence graph</h2>
    {html_evidence_graph(finding)}

    <h2>Safe validation commands</h2>
    <p class="muted">These commands only inspect file/service state. No sc.exe create/start, no DeviceIoControl and no PoC execution are generated.</p>
    {command_html}
    </body></html>"""


def finding_extra(data_json: str) -> dict[str, Any]:
    try:
        return json.loads(data_json or "{}")
    except Exception:
        return {}


def esc(value: Any) -> str:
    import html
    return html.escape(str(value if value is not None else ""))


def badge(priority: str) -> str:
    p=priority.lower()
    cls="crit" if p=="critical" else "high" if p=="high" else "med" if p=="medium" else "ok"
    return f'<span class="badge {cls}">{esc(priority)}</span>'


@app.get("/", response_class=HTMLResponse)
def dashboard(_: str = Depends(require_admin)) -> str:
    with db() as c:
        hosts = c.execute("SELECT * FROM hosts ORDER BY critical DESC, high DESC, known DESC, computer_name").fetchall()
        counts = c.execute("SELECT COUNT(*) hosts,SUM(critical) critical,SUM(high) high,SUM(medium) medium,SUM(known) known FROM hosts").fetchone()
        latest_findings = c.execute(
            """SELECT f.host_id,f.data_json FROM findings f
               JOIN hosts h ON h.host_id=f.host_id
               WHERE f.snapshot_id=h.latest_snapshot_id"""
        ).fetchall()

    host_risk: dict[str, dict[str, int]] = {}
    for item in latest_findings:
        extra=finding_extra(item["data_json"])
        bucket=host_risk.setdefault(item["host_id"], {"exploitability":0,"privesc":0,"research":0,"poc_refs":0})
        try: bucket["exploitability"]=max(bucket["exploitability"],int(extra.get("CurrentExploitabilityScore") or 0))
        except Exception: pass
        try: bucket["privesc"]=max(bucket["privesc"],int(extra.get("PrivilegeEscalationScore") or 0))
        except Exception: pass
        try: bucket["research"]=max(bucket["research"],int(extra.get("ResearchMaturityScore") or 0))
        except Exception: pass
        try:
            if extra.get("HasPublicPoCReference"):
                bucket["poc_refs"] += 1
        except Exception:
            pass

    rows=""
    high_exploit_hosts=sum(1 for v in host_risk.values() if v["exploitability"] >= 70)
    high_privesc_hosts=sum(1 for v in host_risk.values() if v["privesc"] >= 70)
    for h in hosts:
        active=[]
        try:
            for p in json.loads(h["security_products_json"] or "[]"):
                if p.get("Active") or p.get("active"):
                    active.append(p.get("Product") or p.get("product"))
        except Exception:
            pass
        risk=host_risk.get(h["host_id"], {"exploitability":0,"privesc":0,"research":0,"poc_refs":0})
        rows += f"""<tr><td><a href="/host/{esc(h['host_id'])}">{esc(h['computer_name'])}</a></td>
        <td>{esc(h['site'])}</td><td>{esc(h['os_caption'])} {esc(h['build_number'])}</td><td>{esc(h['last_seen'])}</td>
        <td>{h['critical']}</td><td>{h['high']}</td><td>{h['medium']}</td><td>{h['known']}</td>
        <td><b>{risk['exploitability']}</b></td><td><b>{risk['privesc']}</b></td>
        <td><b>{risk['research']}</b></td><td>{risk['poc_refs']}</td>
        <td>{esc(', '.join(active))}</td></tr>"""
    return f"""<!doctype html><html><head><meta charset="utf-8"><title>DriverRiskScout Collector</title>{CSS}</head><body>
    <h1>DriverRiskScout Collector <span class="muted">v{APP_VERSION}</span></h1>
    <div class="cards"><div class="card"><b>{counts['hosts'] or 0}</b><span>Hosts</span></div>
    <div class="card crit"><b>{counts['critical'] or 0}</b><span>Critical</span></div>
    <div class="card high"><b>{counts['high'] or 0}</b><span>High</span></div>
    <div class="card med"><b>{counts['medium'] or 0}</b><span>Medium</span></div>
    <div class="card"><b>{counts['known'] or 0}</b><span>Known</span></div>
    <div class="card high"><b>{high_exploit_hosts}</b><span>Hosts Exploitability ≥70</span></div>
    <div class="card high"><b>{high_privesc_hosts}</b><span>Hosts PrivEsc ≥70</span></div></div>
    <p><a href="/drivers">Fleet Driver Search</a> &nbsp; | &nbsp; <a href="/fleet">Fleet Comparison</a> &nbsp; | &nbsp; <a href="/packages">Package Drift</a> &nbsp; | &nbsp; <a href="/remediation">Remediation Tracking</a></p><h2>Endpoints</h2><table><tr><th>Host</th><th>Site</th><th>OS</th><th>Last seen</th><th>Critical</th><th>High</th><th>Medium</th><th>Known</th><th>Max Exploitability</th><th>Max PrivEsc</th><th>Max Research</th><th>PoC refs</th><th>Active AV/EDR</th></tr>{rows}</table>
    </body></html>"""


@app.get("/fleet", response_class=HTMLResponse)
def fleet_page(_: str = Depends(require_admin)) -> str:
    with db() as c:
        hosts=[dict(r) for r in c.execute("SELECT * FROM hosts ORDER BY computer_name").fetchall()]
        reports=latest_reports(c)
        top=c.execute(
            """SELECT di.sha256,di.file_name,di.company,COUNT(DISTINCT di.host_id) hosts,COUNT(DISTINCT CASE WHEN di.running=1 THEN di.host_id END) running_hosts
               FROM driver_inventory di JOIN hosts h ON h.host_id=di.host_id
               WHERE di.snapshot_id=h.latest_snapshot_id AND di.sha256<>''
               GROUP BY di.sha256,di.file_name,di.company ORDER BY hosts DESC,running_hosts DESC LIMIT 100"""
        ).fetchall()
    rows=""
    for h in hosts:
        rep=reports.get(h["host_id"],{})
        st=rep.get("statistics") or {}
        prot=rep.get("protection") or {}
        rows += f"""<tr><td><a href='/host/{esc(h["host_id"])}'>{esc(h["computer_name"])}</a></td><td>{esc(h["site"])}</td>
        <td>{esc(h["os_caption"])} {esc(h["build_number"])}</td><td>{h["critical"]}</td><td>{h["high"]}</td><td>{h["known"]}</td>
        <td>{esc(st.get("cisa_kev_findings",0))}</td><td>{esc(st.get("ms_blocklist_coverage_gaps",0))}</td>
        <td>{esc(st.get("lineage_vulnerable_history",0))}</td><td>{esc(st.get("signer_elevated",0))}</td>
        <td>{esc(st.get("driver_packages",0))}</td><td>{esc(st.get("package_trust_issues",0))}</td><td>{esc(st.get("device_problems",0))}</td><td>{esc(st.get("package_baseline_changes",0))}</td>
        <td>{esc(st.get("remediation_actions",0))}</td><td>{bool(prot.get("HVCIRegistryEnabled"))}</td><td>{bool(prot.get("VulnerableDriverBlocklistEnabled"))}</td><td>{esc(h["last_seen"])}</td></tr>"""
    drows=""
    for d in top:
        drows += f"<tr><td>{esc(d['file_name'])}</td><td>{esc(d['company'])}</td><td class='small'>{esc(d['sha256'])}</td><td>{d['hosts']}</td><td>{d['running_hosts']}</td></tr>"
    return f"""<!doctype html><html><head><meta charset='utf-8'><title>DriverRiskScout Fleet</title>{CSS}</head><body>
    <p><a href='/'>← Overview</a> &nbsp; | &nbsp; <a href='/packages'>Package Drift</a></p><h1>Fleet Comparison</h1>
    <p class='muted'>Latest snapshot per host. KEV, policy-gap, lineage and signer columns are produced by DriverRiskScout 3.x agents.</p>
    <table><tr><th>Host</th><th>Site</th><th>OS</th><th>Critical</th><th>High</th><th>Known</th><th>KEV</th><th>MS gaps</th><th>Lineage</th><th>Signer</th><th>Packages</th><th>Pkg trust</th><th>Device problems</th><th>Pkg drift</th><th>Actions</th><th>HVCI</th><th>Blocklist</th><th>Last seen</th></tr>{rows}</table>
    <h2>Driver prevalence</h2><table><tr><th>Driver</th><th>Company</th><th>SHA256</th><th>Hosts</th><th>Running hosts</th></tr>{drows}</table>
    </body></html>"""


@app.get("/packages", response_class=HTMLResponse)
def package_drift_page(_: str = Depends(require_admin)) -> str:
    with db() as c:
        rows=fleet_package_drift_rows(c)
    body=""
    for x in rows[:1000]:
        state="SAME VERSION / DIFFERENT FINGERPRINT" if x["SameVersionDifferentFingerprint"] else ("FINGERPRINT DRIFT (MIXED EVIDENCE)" if x["Drift"] else "CONSISTENT")
        cls="crit" if x["SameVersionDifferentFingerprint"] else ("high" if x["Drift"] or x["TrustIssues"] else "")
        obs=" | ".join(
            f"{o['computer_name']}: {o['version']} {o['fingerprint'][:16]}… completeness={o['fingerprint_completeness']} trust={o['trust_status']} devices={o['devices']}"
            for o in x["Observations"][:20]
        )
        body += f"""<tr class='{cls}'><td><b>{esc(state)}</b></td><td>{esc(x['OriginalName'])}</td><td>{esc(x['ProviderName'])}</td>
        <td>{esc(', '.join(x['Versions']))}</td><td>{x['HostCount']}</td><td>{x['FingerprintCount']}</td><td>{x['TrustIssues']}</td>
        <td>{x['UnusedHosts']}</td><td>{x['HighExposureHosts']}</td><td class='small'>{esc(obs)}</td></tr>"""
    return f"""<!doctype html><html><head><meta charset='utf-8'><title>DriverRiskScout Package Drift</title>{CSS}</head><body>
    <p><a href='/'>← Overview</a> &nbsp; | &nbsp; <a href='/fleet'>Fleet Comparison</a></p>
    <h1>Fleet Package Drift</h1>
    <p class='muted'>Latest snapshot per host. Same-version/different-fingerprint is treated as the strongest package-drift anomaly; normal version diversity is shown separately.</p>
    <table><tr><th>Status</th><th>Original INF</th><th>Provider</th><th>Versions</th><th>Hosts</th><th>Fingerprints</th><th>Trust issues</th><th>Unused hosts</th><th>High HW exposure</th><th>Observations</th></tr>{body}</table>
    </body></html>"""


@app.get("/remediation", response_class=HTMLResponse)
def remediation_page(_: str = Depends(require_admin)) -> str:
    with db() as c:
        rows=remediation_tracking_rows(c)
    body=""
    for x in rows[:1000]:
        state="Open" if x["is_open"] else "Resolved"
        body += f"<tr><td>{esc(state)}</td><td>{esc(x['computer_name'])}</td><td>{esc(x['driver'])}</td><td class='small'>{esc(x['sha256'])}</td><td>{esc(x['priority'])}</td><td>{x['max_score']}</td><td>{esc(x['first_seen'])}</td><td>{esc(x['last_seen'])}</td></tr>"
    return f"""<!doctype html><html><head><meta charset='utf-8'><title>DriverRiskScout Remediation</title>{CSS}</head><body>
    <p><a href='/'>← Overview</a></p><h1>Remediation Tracking</h1>
    <p class='muted'>A finding is Open when the same host/driver hash is still present in that host's latest snapshot; otherwise it is shown as Resolved.</p>
    <table><tr><th>Status</th><th>Host</th><th>Driver</th><th>SHA256</th><th>Priority</th><th>Max score</th><th>First seen</th><th>Last seen</th></tr>{body}</table>
    </body></html>"""


@app.get("/host/{host_id}", response_class=HTMLResponse)
def host_page(host_id: str, _: str = Depends(require_admin)) -> str:
    with db() as c:
        h = c.execute("SELECT * FROM hosts WHERE host_id=?", (host_id,)).fetchone()
        if not h:
            raise HTTPException(404,"Host not found.")
        f = c.execute("SELECT * FROM findings WHERE host_id=? ORDER BY received_at DESC,score DESC LIMIT 100",(host_id,)).fetchall()
        ch = c.execute("SELECT * FROM changes WHERE host_id=? ORDER BY received_at DESC LIMIT 100",(host_id,)).fetchall()
        research_leads=[]
        if h["latest_snapshot_id"]:
            snap=c.execute("SELECT payload_gzip FROM snapshots WHERE id=?",(h["latest_snapshot_id"],)).fetchone()
            if snap:
                try:
                    payload=json.loads(gzip.decompress(snap["payload_gzip"]).decode("utf-8"))
                    research_leads=(((payload.get("report") or {}).get("exploit_intel") or {}).get("inventory_leads") or [])
                except Exception:
                    research_leads=[]
    frows=""
    for x in f:
        extra=finding_extra(x['data_json'])
        frows += f"<tr><td>{esc(x['received_at'])}</td><td>{badge(x['priority'] or '')}</td><td><a href='/finding/{x['id']}'>{esc(x['driver'])}</a></td><td>{esc(x['classification'])}</td><td>{x['score']}</td><td>{bool(x['running'])}</td><td><b>{esc(extra.get('CurrentExploitabilityScore',''))}</b> {esc(extra.get('CurrentExploitabilityLevel',''))}</td><td>{esc(extra.get('PotentialIfLoadedScore',''))}</td><td>{esc(extra.get('PrivilegeEscalationScore',''))}</td><td>{esc(extra.get('ResearchMaturityScore',''))}</td><td>{esc(extra.get('ExploitIntelMaxCVSS',''))}</td><td>{esc(extra.get('HasPublicPoCReference',''))}</td><td>{esc(extra.get('Reachability',''))}</td><td class='small'>{esc(extra.get('PrivilegeEscalationAssessment',''))}</td><td class='small'>{esc(x['policy_assessment'])}</td></tr>"
    leadrows=""
    for lead in research_leads[:200]:
        leadrows += (
            f"<tr><td>{esc(lead.get('FileName',''))}</td><td>{esc(lead.get('FileVersion',''))}</td>"
            f"<td>{esc(lead.get('CVE',''))}</td><td><b>{esc(lead.get('ApplicabilityStatus','ResearchLead'))}</b></td>"
            f"<td>{esc(lead.get('ApplicabilityConfidence',''))}</td><td>{esc(lead.get('CurrentOS',''))}</td>"
            f"<td>{esc(lead.get('CurrentBuild',''))}</td><td class='small'>{esc(lead.get('AffectedRange',''))}</td>"
            f"<td>{esc(lead.get('CVSS',''))}</td><td>{esc(lead.get('CisaKev',False))}</td>"
            f"<td class='small'>{esc(lead.get('ApplicabilityReason',lead.get('Applicability','')))}</td></tr>"
        )
    crows=""
    for x in ch:
        crows += f"<tr><td>{esc(x['received_at'])}</td><td>{esc(x['change_type'])}</td><td>{esc(x['severity'])}</td><td class='small'>{esc(x['data_json'])}</td></tr>"
    return f"""<!doctype html><html><head><meta charset="utf-8"><title>{esc(h['computer_name'])}</title>{CSS}</head><body>
    <p><a href="/">← Overview</a></p><h1>{esc(h['computer_name'])}</h1>
    <p class="muted">{esc(h['os_caption'])} build {esc(h['build_number'])} — last seen {esc(h['last_seen'])}</p>
    <h2>Latest protection</h2><pre>{esc(json.dumps(json.loads(h['protection_json'] or '{}'),indent=2,ensure_ascii=False))}</pre>
    <h2>Latest security products</h2><pre>{esc(json.dumps(json.loads(h['security_products_json'] or '[]'),indent=2,ensure_ascii=False))}</pre>
    <h2>Findings history</h2><table><tr><th>Received</th><th>Priority</th><th>Driver</th><th>Class</th><th>Remediation</th><th>Running</th><th>Exploitability</th><th>Potential if loaded</th><th>PrivEsc</th><th>Research</th><th>Max CVSS</th><th>PoC ref</th><th>Reachability</th><th>Privilege assessment</th><th>Policy</th></tr>{frows}</table>
    <h2>CVE applicability</h2>
    <p class="muted">Local OS/build applicability for supplied research mappings. ResearchLead remains unresolved; NotAffected is outside the bundled affected scope; StaleMapping is outdated intelligence.</p>
    <table><tr><th>Driver</th><th>Version</th><th>CVE</th><th>Status</th><th>Confidence</th><th>Current OS</th><th>Current build</th><th>Affected range</th><th>CVSS</th><th>KEV</th><th>Reason</th></tr>{leadrows}</table>
    <p><a href="/fleet">Fleet Comparison</a> &nbsp; | &nbsp; <a href="/packages">Package Drift</a> &nbsp; | &nbsp; <a href="/remediation">Remediation Tracking</a></p>
    <h2>Changes</h2><table><tr><th>Received</th><th>Type</th><th>Severity</th><th>Data</th></tr>{crows}</table></body></html>"""


CSS = """<style>
body{font-family:Segoe UI,Arial,sans-serif;margin:28px;background:#f4f6f9;color:#1f2937}a{color:#175cd3}
.muted{font-size:14px;color:#667085;font-weight:400}.cards{display:flex;gap:12px;flex-wrap:wrap}.card{background:#fff;border-radius:10px;padding:15px 22px;box-shadow:0 1px 5px #0002}.card b{font-size:28px;display:block}.card span{font-size:12px}
.crit b,.badge.crit{color:#b42318}.high b,.badge.high{color:#d92d20}.med b,.badge.med{color:#b54708}.ok{color:#087f5b}.badge{font-weight:700}
table{width:100%;border-collapse:collapse;background:#fff;margin-top:12px}th,td{padding:9px;border-bottom:1px solid #e5e7eb;text-align:left;font-size:13px;vertical-align:top}th{background:#111827;color:#fff}.small{font-size:11px;word-break:break-word;max-width:520px}pre{background:#111827;color:#f9fafb;padding:14px;border-radius:8px;overflow:auto;white-space:pre-wrap}.warning{background:#fff7ed;border:1px solid #fed7aa;padding:14px;border-radius:8px;margin:14px 0}.kv{display:grid;grid-template-columns:210px 1fr;gap:6px 16px;background:#fff;padding:16px;border-radius:8px}.command{background:#fff;padding:12px 16px;border-radius:8px;margin:12px 0}
</style>"""
