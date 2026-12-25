"""Read-only verification of a bundled example and an optional local proposal."""

import json
from pathlib import Path
from typing import Any

from .investigator import ArgumentForm, InvestigatorReport
from .investigator_examples import InvestigationExample, example_source, investigate_example
from .local_source import LocalSourceError, _load_local_data
from .verifier import VerificationAgent, VerificationError, VerificationReport


def _unique_fields(items: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(items)
    if len(result) != len(items):
        raise ValueError("duplicate_field")
    return result


def _read_proposal(example: InvestigationExample, receipt: str) -> InvestigatorReport:
    root = Path.cwd() / ".local" / "investigator"
    try:
        _, raw = _load_local_data(root, receipt, suffix=".json", max_bytes=32_768)
    except LocalSourceError as error:
        raise VerificationError("verification_receipt_" + error.code.removeprefix("source_")) from None
    try:
        data = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=_unique_fields)
        # Support direct CLI JSON and the local experiment envelope. Never read a source path from it.
        if "report" in data:
            if data["example"] != example.value:
                raise ValueError("example_mismatch")
            data = data["report"]
        if (data["report_type"] != "investigator_proposal" or data["schema_version"] not in {"1.0", "2.0"}
                or data["run"]["verification_status"] != "unverified"
                or data["trace_result"] != "inconclusive"):
            raise ValueError("proposal_header_missing")
        return InvestigatorReport.model_validate(data)
    except (ValueError, TypeError, KeyError, RecursionError):
        raise VerificationError("verification_invalid_receipt") from None


def verify_example(example: InvestigationExample, *, receipt: str | None = None,
                   check: ArgumentForm | None = None) -> VerificationReport:
    if receipt is None and check is not None:
        raise VerificationError("verification_check_requires_legacy_receipt")
    proposal = (_read_proposal(example, receipt) if receipt is not None else
                investigate_example(example, provider="mock", with_premise=True))
    return VerificationAgent().verify(proposal, example.value + ".py", example_source(example),
                                      check=check)
