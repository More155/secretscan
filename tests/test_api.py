"""Tests de secretscan.api."""

import json

import pytest
from fastapi.testclient import TestClient

from secretscan import __version__
from secretscan.api import MAX_FILES, MAX_TOTAL_BYTES, app

GITHUB_TOKEN = "ghp_" + "Na1Hedcm4pMbXDuCL1mHoOsFaQfDPrAJ71fT"
SLACK_TOKEN = "xoxb-" + "123456789012-1234567890123-abcdefghijklmnopqrstuvwx"

client = TestClient(app)


def post(files: list[dict[str, str]], **extra: str):
    """Envía un pedido de escaneo."""
    return client.post("/scan", json={"files": files, **extra})


def test_health() -> None:
    response = client.get("/health")

    assert response.status_code == 200
    assert response.json() == {"status": "ok", "version": __version__}


def test_scan_finds_a_secret_and_never_returns_it() -> None:
    response = post(
        [{"path": "config.py", "content": f"A = 1\nT = '{GITHUB_TOKEN}'\n"}]
    )

    assert response.status_code == 200
    body = response.json()
    assert body["total"] == 1
    assert body["by_severity"] == {"high": 1, "medium": 0, "low": 0}
    finding = body["findings"][0]
    assert finding["rule_id"] == "github-token"
    assert finding["file_path"] == "config.py"
    assert finding["line"] == 2
    assert finding["masked_value"] == "ghp_********71fT"
    assert finding["commit"] is None
    assert GITHUB_TOKEN not in response.text


def test_scan_of_clean_content_has_no_findings() -> None:
    response = post([{"path": "a.py", "content": "x = 1\n"}])

    assert response.status_code == 200
    assert response.json() == {
        "total": 0,
        "by_severity": {"high": 0, "medium": 0, "low": 0},
        "findings": [],
    }


def test_response_has_the_same_schema_as_the_json_report() -> None:
    from secretscan.report import to_json
    from secretscan.scanners.text import default_detectors, scan_text

    content = f"T = '{GITHUB_TOKEN}'\n"
    expected = json.loads(
        to_json(scan_text(content, "a.py", default_detectors()))
    )

    response = post([{"path": "a.py", "content": content}])

    assert response.json() == expected


def test_findings_follow_the_order_of_the_files() -> None:
    response = post(
        [
            {"path": "b.txt", "content": f"{SLACK_TOKEN}\n"},
            {"path": "a.txt", "content": f"x\n{GITHUB_TOKEN}\n"},
        ]
    )

    findings = response.json()["findings"]
    assert [(f["file_path"], f["line"]) for f in findings] == [
        ("b.txt", 1),
        ("a.txt", 2),
    ]


def test_ignore_text_can_skip_paths_and_rules() -> None:
    files = [
        {"path": "docs/a.md", "content": f"{GITHUB_TOKEN}\n"},
        {"path": "src/b.txt", "content": f"{SLACK_TOKEN}\n"},
        {"path": "src/c.txt", "content": f"{GITHUB_TOKEN}\n"},
    ]

    response = post(files, ignore="docs/\nrule:slack-token")

    findings = response.json()["findings"]
    assert [f["file_path"] for f in findings] == ["src/c.txt"]


def test_binary_content_is_skipped() -> None:
    response = post([{"path": "a.bin", "content": f"\x00{GITHUB_TOKEN}"}])

    assert response.json()["total"] == 0


def test_aws_example_key_is_ignored_by_default() -> None:
    key = "AKIA" + "IOSFODNN7EXAMPLE"

    response = post([{"path": "doc.md", "content": f"ejemplo {key}\n"}])

    assert response.json()["total"] == 0


@pytest.mark.parametrize(
    "body",
    [
        {},
        {"files": []},
        {"files": [{"path": "", "content": "x"}]},
        {"files": [{"path": "a.py"}]},
        {"files": [{"path": "a" * 501, "content": "x"}]},
        {"files": "no es una lista"},
    ],
)
def test_invalid_requests_return_422(body: dict) -> None:
    response = client.post("/scan", json=body)

    assert response.status_code == 422


def test_too_many_files_return_422() -> None:
    files = [
        {"path": f"f{n}.txt", "content": "x"} for n in range(MAX_FILES + 1)
    ]

    assert post(files).status_code == 422


def test_too_much_content_returns_422() -> None:
    big = "x" * (MAX_TOTAL_BYTES + 1)

    assert post([{"path": "a.txt", "content": big}]).status_code == 422


def test_huge_declared_body_returns_413() -> None:
    response = client.post(
        "/scan",
        content=b"{}",
        headers={
            "content-type": "application/json",
            "content-length": "999999999",
        },
    )

    assert response.status_code == 413


def test_validation_errors_do_not_echo_the_content() -> None:
    response = post([{"path": "", "content": f"T = '{GITHUB_TOKEN}'"}])

    assert response.status_code == 422
    assert GITHUB_TOKEN not in response.text
    assert "input" not in response.json()["detail"][0]


def test_get_on_scan_is_not_allowed() -> None:
    assert client.get("/scan").status_code == 405


def test_openapi_documents_the_endpoints() -> None:
    schema = client.get("/openapi.json").json()

    assert set(schema["paths"]) == {"/health", "/scan"}
