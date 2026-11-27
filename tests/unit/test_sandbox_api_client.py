import pytest
from reversex.dynamic.sandbox_api import DynamicSandboxAPIClient, CloudSandboxReport


def test_sandbox_api_simulation_report():
    client = DynamicSandboxAPIClient(provider="VIRUSTOTAL", api_key="")
    report = client.query_sandbox("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")

    assert isinstance(report, CloudSandboxReport)
    assert report.verdict in ("BENIGN", "SUSPICIOUS", "MALICIOUS")
    assert len(report.spawned_processes) > 0
    assert len(report.contacted_ips) > 0
    assert len(report.mitre_techniques) > 0
    assert "Dynamic Sandbox Telemetry" in report.raw_summary


def test_sandbox_api_any_run_mode():
    client = DynamicSandboxAPIClient(provider="ANY_RUN")
    report = client.query_sandbox("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
    assert "ANY.RUN" in report.provider
    assert report.verdict == "OFFLINE / LOCAL ONLY"
    assert report.threat_score == 0


def test_sandbox_api_hybrid_analysis_mode():
    client = DynamicSandboxAPIClient(provider="HYBRID_ANALYSIS", api_key="")
    report = client.query_sandbox("44d88612fea8a8f36de82e1278abb02f")
    assert report.sha256 == "44d88612fea8a8f36de82e1278abb02f"
    assert report.threat_score >= 0
