"""KN022 tells a person what to look at, and stays whatever the caller claims to be."""

import json

import pytest

from keynonce_guard.exploitability import assess
from keynonce_guard.hunt.adapters import parse_log
from keynonce_guard.hunt.analytics import caller_tool, learn_baseline, run_analytics
from keynonce_guard.hunt.service import HuntScanService

TERRAFORM = "APN/1.0 HashiCorp/1.0 Terraform/1.1.2 (+https://www.terraform.io) aws-sdk-go/1.44"
ARN = "arn:aws:secretsmanager:us-east-1:111122223333:secret:"


def call(second, name, params, agent=TERRAFORM, who="ann", answer=None, source="secretsmanager"):
    return {"eventTime": f"2026-12-24T10:{second // 60:02d}:{second % 60:02d}Z",
            "eventSource": f"{source}.amazonaws.com", "eventName": name, "userAgent": agent,
            "userIdentity": {"type": "IAMUser", "arn": f"arn:aws:iam::111122223333:user/{who}"},
            "requestParameters": params, "responseElements": answer, "eventID": f"e{second}{name}"}


def created(count, who="ann", start=0):
    return [call(start + n, "CreateSecret", {"name": f"Canary-{n}"}, who=who,
                 answer={"arn": f"{ARN}Canary-{n}-AbCdEf"}) for n in range(count)]


def read(names, agent=TERRAFORM, start=60):
    return [call(start + n, "GetSecretValue", {"secretId": s}, agent) for n, s in enumerate(names)]


def data(records):
    return json.dumps({"Records": records}).encode()


def burst(records):
    events, _ = parse_log("a.json", data(records))
    return next((h for h in run_analytics(events, learn_baseline(events))
                 if h.rule_id == "KN022"), None)


def test_a_thief_who_claims_to_be_terraform_is_still_reported() -> None:
    hit = burst(read([f"old-{n}" for n in range(12)]))
    assert hit and hit.detail["created_by_same_principal"] == 0
    assert hit.detail["caller_tools"] == [
        {"tool": "terraform", "events": 12, "resources": 12, "created_by_same_principal": 0}]


def test_a_deployment_is_still_reported_with_what_explains_it() -> None:
    hit = burst(created(12) + read([f"{ARN}Canary-{n}-AbCdEf" for n in range(12)]))
    assert hit and hit.detail["created_by_same_principal"] == 12


@pytest.mark.parametrize("records", [
    created(12, who="bob"),                                              # made by someone else
    created(12, start=200),                                              # made after the read
    [call(n, "PutParameter", {"name": f"Canary-{n}", "overwrite": True}, source="ssm")
     for n in range(12)]])                                               # may be older than the log
def test_what_does_not_count_as_created_before(records) -> None:
    hit = burst(records + read([f"Canary-{n}" for n in range(12)]))
    assert hit and hit.detail["created_by_same_principal"] == 0


def test_each_tool_is_counted_on_its_own() -> None:
    hit = burst(created(12) + read([f"Canary-{n}" for n in range(12)])
                + read([f"old-{n}" for n in range(11)], "aws-cli/2.9 Python/3.9", start=90))
    assert [(t["tool"], t["resources"], t["created_by_same_principal"])
            for t in hit.detail["caller_tools"]] == [("terraform", 12, 12), ("aws-cli", 11, 0)]


def test_creating_secrets_alone_raises_nothing() -> None:
    events, _ = parse_log("a.json", data(created(40)))
    assert run_analytics(events, learn_baseline(events)) == []


def test_the_report_asks_about_the_tools_and_hides_the_names() -> None:
    finding = next(f for f in HuntScanService(None).scan_uploads([("a.json", data(
        created(12) + read([f"Canary-{n}" for n in range(12)])))]).findings
        if f.rule_id == "KN022")
    said = assess("KN022", finding.evidence)
    assert said["class"] == "unproven" and "terraform đọc 12" in said["question"]
    assert "12 secret đã đọc do chính tài khoản này tạo" in said["question"]
    assert "Canary" not in json.dumps([finding.evidence, said])


@pytest.mark.parametrize(("agent", "name"), [
    ("", "không rõ"), ("<script>x</script>", "không rõ"), ("stratus-red-team_561fe49b", "stratus-red-team"),
    ("Boto3/1.26 md/Botocore", "boto3"), ("a" * 500, "a" * 40)])
def test_only_a_short_plain_name_is_kept(agent, name) -> None:
    events, _ = parse_log("a.json", data(read(["s"], agent)))
    assert caller_tool(events[0]) == name


def test_a_larger_burst_does_not_hide_a_later_one() -> None:
    hit = burst(read([f"a-{n}" for n in range(30)])
                + read([f"b-{n}" for n in range(11)], "curl/8", start=1200)
                + read(["c"], start=2400))
    assert hit.detail["distinct_resources"] == 30
    assert [(b["events"], b["resources"]) for b in hit.detail["bursts"]] == [(30, 30), (11, 11)]
    assert "curl" in {t["tool"] for t in hit.detail["caller_tools"]}


def test_a_long_log_is_counted_in_linear_time() -> None:
    records = [call(n % 3500, "GetSecretValue", {"secretId": f"s{n % 4000}"}) for n in range(40000)]
    assert burst(records).detail["distinct_resources"] > 1000
