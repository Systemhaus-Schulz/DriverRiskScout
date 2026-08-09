import importlib, os
from pathlib import Path

def test_ingest_and_dashboard(tmp_path, monkeypatch):
    monkeypatch.setenv("DRS_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("DRS_DB_PATH", str(tmp_path/"test.sqlite3"))
    monkeypatch.setenv("DRS_WAZUH_PATH", str(tmp_path/"wazuh.ndjson"))
    monkeypatch.setenv("DRS_INGEST_API_KEY", "test-ingest")
    monkeypatch.setenv("DRS_ADMIN_USER", "admin")
    monkeypatch.setenv("DRS_ADMIN_PASSWORD", "test-admin")
    monkeypatch.setenv("DRS_ONLINE_ENRICHMENT", "false")

    import app as appmod
    appmod = importlib.reload(appmod)
    appmod.init_db()
    from fastapi.testclient import TestClient
    client=TestClient(appmod.app)

    payload={
      "schema_version":"2.3",
      "report":{
        "scan_id":"scan-1","created_at":"2026-08-09T13:00:00+02:00",
        "tool":{"name":"DriverRiskScout","version":"2.3.0","mode":"Agent"},
        "host":{"computer_name":"PC01","os_caption":"Windows 11 Pro","build_number":"26200"},
        "statistics":{"files":900,"known":1,"suspicious":0,"critical":0,"high":0,"medium":1},
        "protection":{"HVCIRegistryEnabled":True},
        "security_products":{"products":[{"Product":"Microsoft Defender Antivirus","Active":True}]},
        "exploit_intel":{
          "enabled":True,
          "inventory_leads":[{
            "FileName":"afd.sys","FileVersion":"test","CVE":"CVE-2023-21768",
            "Type":"Local-Privilege-Escalation","CVSS":7.8,
            "Applicability":"Research lead only: filename mapping matched; affected version/build is not established"
          }]
        },
        "findings":[{
          "Priority":"Medium",
          "Classification":"Known",
          "FileName":"IOMap64.sys",
          "Path":"C:\\Windows\\System32\\drivers\\IOMap64.sys",
          "SHA256":"e"*64,
          "Running":False,
          "State":"File only",
          "RemediationScore":44,
          "PolicyAssessment":"Unknown",
          "CurrentExploitabilityScore":30,
          "CurrentExploitabilityLevel":"Guarded",
          "PotentialIfLoadedScore":60,
          "PotentialIfLoadedLevel":"Elevated",
          "PrivilegeEscalationScore":20,
          "VulnerabilityConfidence":"Very High",
          "Reachability":"Not currently active",
          "LowPrivilegeAccess":"Not established",
          "Primitive":"See intelligence source",
          "PrivilegeEscalationAssessment":"Known vulnerable sample, but privilege-escalation primitive is not established by current metadata",
          "CVEList":["CVE-2024-41498"],
          "CVEs":"CVE-2024-41498",
          "DriverServices":"IOMap64",
          "PatchAssessment":"Exact known-vulnerable sample hash present",
          "InvestigationConclusion":"Known vulnerability evidence is present, but the driver is not currently running.",
          "InvestigationSafetyNote":"Read-only validation only.",
          "ExploitIntelMatchCount":1,
          "ExploitIntelCves":["CVE-2024-41498"],
          "ExploitIntelTypes":["Local-Privilege-Escalation"],
          "ExploitIntelMaxCVSS":7.8,
          "HasPublicPoCReference":True,
          "ResearchMaturityScore":85,
          "ExploitIntelMatches":[{
            "CVE":"CVE-2024-41498",
            "Type":"Local-Privilege-Escalation",
            "CVSS":7.8,
            "SourceVerifiedFlag":True,
            "Description":"Test research mapping",
            "Applicability":"Affected driver filename mapping only; affected version/build is not provided by this database",
            "Url":"https://github.com/example/research"
          }],
          "MatchEvidence":[{"Type":"Exact SHA256","Source":"LOLDrivers","Confidence":"Very High","Evidence":"Exact hash"}],
          "InvestigationSources":[{"Name":"GitHub - exact SHA256 search","Kind":"Research","Trust":"Secondary","Url":"https://github.com/search?q=test&type=code","Query":"hash"}],
          "SafeValidationCommands":[{"Title":"Hash","Purpose":"Verify hash","Command":"Get-FileHash C:\\Windows\\System32\\drivers\\IOMap64.sys -Algorithm SHA256"}]
        }],
        "changes":{"driver_changes":[],"protection_changes":[]}
      },
      "wazuh_events":[{"driver_risk_scout":{"type":"summary","computer":"PC01"}}],
      "inventory":[{"FileName":"IOMap64.sys","Path":"C:\\Windows\\System32\\drivers\\IOMap64.sys","SHA256":"e"*64,"State":"File only","Company":"ASUS","FileVersion":"2.50","Running":False}]
    }
    r=client.post("/api/v1/ingest",headers={"X-DRS-API-Key":"test-ingest"},json=payload)
    assert r.status_code==200, r.text
    r2=client.post("/api/v1/ingest",headers={"X-DRS-API-Key":"test-ingest"},json=payload)
    assert r2.status_code==200
    assert r2.json().get("duplicate") is True
    r=client.get("/api/v1/hosts",auth=("admin","test-admin"))
    assert r.status_code==200
    assert r.json()[0]["computer_name"]=="PC01"
    r=client.get("/",auth=("admin","test-admin"))
    assert r.status_code==200
    assert "PC01" in r.text
    r=client.get("/api/v1/drivers?name=IOMap64",auth=("admin","test-admin"))
    assert r.status_code==200
    assert r.json()[0]["file_name"]=="IOMap64.sys"

    host=client.get("/api/v1/hosts",auth=("admin","test-admin")).json()[0]
    hp=client.get(f"/host/{host['host_id']}",auth=("admin","test-admin"))
    assert hp.status_code==200
    assert "Inventory research leads" in hp.text
    assert "CVE-2023-21768" in hp.text

    host=client.get("/api/v1/hosts",auth=("admin","test-admin")).json()[0]
    details=client.get(f"/api/v1/hosts/{host['host_id']}",auth=("admin","test-admin")).json()
    finding_id=details["findings"][0]["id"]
    r=client.get(f"/finding/{finding_id}",auth=("admin","test-admin"))
    assert r.status_code==200
    assert "Vulnerability Investigation" in r.text
    assert "GitHub - exact SHA256 search" in r.text
    assert "Safe validation commands" in r.text
    assert "Bundled exploit intelligence" in r.text
    assert "Test research mapping" in r.text
    assert "Research maturity" in r.text
    r=client.get(f"/api/v1/findings/{finding_id}",auth=("admin","test-admin"))
    assert r.status_code==200
    assert r.json()["online_enrichment"]["enabled"] is False
