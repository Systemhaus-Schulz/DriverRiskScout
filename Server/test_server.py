import importlib, os, copy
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
      "schema_version":"3.1",
      "report":{
        "scan_id":"scan-1","created_at":"2026-08-09T13:00:00+02:00",
        "tool":{"name":"DriverRiskScout","version":"3.1.0","mode":"Agent"},
        "host":{"computer_name":"PC01","os_caption":"Windows 11 Pro","build_number":"26200"},
        "statistics":{"files":900,"known":1,"suspicious":0,"critical":0,"high":0,"medium":1,"cisa_kev_findings":1,"ms_blocklist_coverage_gaps":1,"lineage_vulnerable_history":1,"signer_elevated":1,"driver_packages":1,"unused_driver_packages":0,"package_trust_issues":0,"device_problems":0,"package_baseline_changes":0,"hardware_exposure_high":1,"code_integrity_blocks":0,"remediation_actions":3},
        "protection":{"HVCIRegistryEnabled":True},
        "security_products":{"products":[{"Product":"Microsoft Defender Antivirus","Active":True}]},
        "exploit_intel":{
          "enabled":True,
          "inventory_leads":[{
            "FileName":"afd.sys","FileVersion":"test","CVE":"CVE-2023-21768",
            "Type":"Local-Privilege-Escalation","CVSS":7.8,
            "ApplicabilityStatus":"NotAffected",
            "ApplicabilityConfidence":"High",
            "CurrentOS":"Windows 11 25H2",
            "CurrentBuild":"10.0.26200.8875",
            "AffectedRange":"Windows11 21H2; Windows11 22H2; WindowsServer 2022",
            "CisaKev":False,
            "ApplicabilityReason":"Current release Windows 11 25H2 is not in the affected-release list."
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
          "CisaKevLive":True,
          "CisaKevCves":["CVE-2024-41498"],
          "LocalSignerRisk":"Elevated",
          "TimelineEventCount":1,
          "TimelineLoadCount":1,
          "FirstObservedLoad":"2026-08-09T12:00:00Z",
          "LastObservedLoad":"2026-08-09T12:00:00Z",
          "PackagePublishedName":"oem42.inf",
          "PackageOriginalName":"iomap.inf",
          "PackageFingerprint":"a"*64,
          "PackageTrustStatus":"Verified",
          "PackageDevicesCount":1,
          "PackageUnused":False,
          "HardwareExposureScore":65,
          "HardwareExposureLevel":"High",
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
        "changes":{"driver_changes":[],"protection_changes":[]},
        "intelligence":{"kev_entries":1000,"loldrivers_entries":700,"loldrivers_samples":900,"microsoft_blocklist":{"CoverageGapCandidates":1}},
        "policy_simulation":{"rows":[{"FileName":"IOMap64.sys","PolicyGap":True}],"gaps":1},
        "driver_lineage":{"rows":[{"Identity":"IOMap64.sys","OlderVulnerableCopies":1}],"historical_vulnerable":1},
        "signer_intelligence":{"rows":[{"Signer":"ASUS","LocalSignerRisk":"Elevated"}],"elevated":1},
        "package_intelligence":{
          "enabled":True,"available":True,"package_count":1,"unused_count":0,"trust_issue_count":0,
          "high_hardware_exposure":1,"device_problem_count":0,"code_integrity_block_count":0,
          "baseline_change_count":0,"device_problems":[],"code_integrity_decisions":[],"baseline_changes":[],
          "trust_graphs":[{"Package":"oem42.inf","Fingerprint":"a"*64,"Nodes":[],"Edges":[]}],
          "packages":[{
            "PublishedName":"oem42.inf","OriginalName":"iomap.inf","PackageIdentity":"iomap.inf|asus|system",
            "ProviderName":"ASUS","ClassName":"System","DriverVersion":"2.50","PackageFingerprint":"a"*64,
            "FingerprintCompleteness":"Full","TrustStatus":"Verified","DevicesCount":1,"DeviceProblems":0,"Unused":False,
            "HardwareExposureScore":65,"HardwareExposureLevel":"High","BootCritical":False
          }]
        },
        "remediation":{"actions":[{"Driver":"IOMap64.sys","Priority":"High"}],"count":1},
        "evidence_graph":{"graphs":[],"count":1},
        "timeline":{"events":[],"count":1,"loads":1}
      },
      "wazuh_events":[{"driver_risk_scout":{"type":"summary","computer":"PC01"}}],
      "inventory":[{"FileName":"IOMap64.sys","Path":"C:\\Windows\\System32\\drivers\\IOMap64.sys","SHA256":"e"*64,"State":"File only","Company":"ASUS","FileVersion":"2.50","Running":False,"PackagePublishedName":"oem42.inf","PackageFingerprint":"a"*64,"PackageTrustStatus":"Verified","HardwareExposureScore":65}]
    }
    r=client.post("/api/v1/ingest",headers={"X-DRS-API-Key":"test-ingest"},json=payload)
    assert r.status_code==200, r.text
    r2=client.post("/api/v1/ingest",headers={"X-DRS-API-Key":"test-ingest"},json=payload)
    assert r2.status_code==200
    assert r2.json().get("duplicate") is True

    payload2=copy.deepcopy(payload)
    payload2["report"]["scan_id"]="scan-2"
    payload2["report"]["host"]["computer_name"]="PC02"
    payload2["report"]["package_intelligence"]["packages"][0]["PackageFingerprint"]="b"*64
    payload2["report"]["package_intelligence"]["trust_graphs"][0]["Fingerprint"]="b"*64
    payload2["inventory"][0]["PackageFingerprint"]="b"*64
    r3=client.post("/api/v1/ingest",headers={"X-DRS-API-Key":"test-ingest"},json=payload2)
    assert r3.status_code==200, r3.text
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
    assert "CVE applicability" in hp.text
    assert "CVE-2023-21768" in hp.text
    assert "NotAffected" in hp.text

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
    assert "Evidence graph" in r.text
    assert "CISA KEV" in r.text
    r=client.get(f"/api/v1/findings/{finding_id}",auth=("admin","test-admin"))
    assert r.status_code==200
    assert r.json()["online_enrichment"]["enabled"] is False
    fleet=client.get("/fleet",auth=("admin","test-admin"))
    assert fleet.status_code==200
    assert "Fleet Comparison" in fleet.text
    assert "PC01" in fleet.text
    fleet_api=client.get("/api/v1/fleet/summary",auth=("admin","test-admin"))
    assert fleet_api.status_code==200
    assert fleet_api.json()["host_count"]==2
    pkg=client.get("/packages",auth=("admin","test-admin"))
    assert pkg.status_code==200
    assert "Fleet Package Drift" in pkg.text
    assert "SAME VERSION / DIFFERENT FINGERPRINT" in pkg.text
    pkg_api=client.get("/api/v1/fleet/package-drift",auth=("admin","test-admin"))
    assert pkg_api.status_code==200
    assert pkg_api.json()["same_version_different_fingerprint"]==1
    assert pkg_api.json()["drift_count"]==1

    rem=client.get("/remediation",auth=("admin","test-admin"))
    assert rem.status_code==200
    assert "Remediation Tracking" in rem.text
    rem_api=client.get("/api/v1/remediation",auth=("admin","test-admin"))
    assert rem_api.status_code==200
    assert len(rem_api.json())>=1
