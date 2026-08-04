"""Offline metrics for independently labelled Rules MVP/Pilot cases.

The module accepts only explicit, already adjudicated records. It never treats
missing labels as passing data; an incomplete dataset is reported as
``UNMEASURED`` by the release gate.
"""

from __future__ import annotations

import math
from collections import Counter
from collections.abc import Mapping, Sequence
from typing import Any

from .schema_validation import validate_schema

VERDICTS = ("COMPLIANT", "PARTIAL", "NON_COMPLIANT", "UNDETERMINED")


class PilotDataError(ValueError):
    """Raised when an evaluation record is malformed."""


def _value(record: Mapping[str, Any], key: str, *, nested: str | None = None) -> Any:
    value = record.get(key)
    if nested and isinstance(value, Mapping):
        return value.get(nested)
    return value


def _verdict(value: Any, *, field: str) -> str:
    if isinstance(value, Mapping):
        value = value.get("verdict")
    value = str(value or "")
    if value not in VERDICTS:
        raise PilotDataError(f"{field} must be one of {', '.join(VERDICTS)}")
    return value


def _labels(records: Sequence[Mapping[str, Any]], key: str) -> list[str]:
    return [_verdict(record.get(key), field=key) for record in records]


def cohen_kappa(first: Sequence[str], second: Sequence[str]) -> float:
    """Calculate unweighted Cohen's kappa for the four verdict classes."""
    if len(first) != len(second) or not first:
        raise PilotDataError("kappa requires two non-empty label sets of equal length")
    n = len(first)
    observed = sum(left == right for left, right in zip(first, second, strict=True)) / n
    left_counts = Counter(first)
    right_counts = Counter(second)
    expected = sum(left_counts[label] * right_counts[label] for label in VERDICTS) / (n * n)
    if expected == 1.0:
        return 1.0
    return (observed - expected) / (1.0 - expected)


def macro_f1(gold: Sequence[str], predicted: Sequence[str]) -> float:
    if len(gold) != len(predicted) or not gold:
        raise PilotDataError("macro-F1 requires two non-empty label sets of equal length")
    scores: list[float] = []
    for label in VERDICTS:
        pairs = zip(gold, predicted, strict=True)
        true_positive = sum(actual == label and guess == label for actual, guess in pairs)
        pairs = zip(gold, predicted, strict=True)
        false_positive = sum(actual != label and guess == label for actual, guess in pairs)
        pairs = zip(gold, predicted, strict=True)
        false_negative = sum(actual == label and guess != label for actual, guess in pairs)
        denominator = 2 * true_positive + false_positive + false_negative
        scores.append((2 * true_positive / denominator) if denominator else 0.0)
    return sum(scores) / len(scores)


def _span_set(value: Any) -> set[str]:
    if isinstance(value, Mapping):
        value = value.get("evidence_spans", value.get("evidence_link_ids", []))
    if value is None:
        return set()
    if isinstance(value, str):
        raise PilotDataError("evidence spans and missing elements must be arrays")
    if not isinstance(value, (list, tuple, set)):
        raise PilotDataError("evidence spans and missing elements must be arrays")
    return {str(item) for item in value if str(item)}


def _set_metrics(gold: list[set[str]], predicted: list[set[str]]) -> dict[str, Any]:
    true_positive = sum(
        len(expected & actual) for expected, actual in zip(gold, predicted, strict=True)
    )
    predicted_total = sum(len(actual) for actual in predicted)
    gold_total = sum(len(expected) for expected in gold)
    return {
        "precision": true_positive / predicted_total if predicted_total else None,
        "recall": true_positive / gold_total if gold_total else None,
        "true_positive": true_positive,
        "predicted": predicted_total,
        "gold": gold_total,
    }


def _optional_rate(records: Sequence[Mapping[str, Any]], key: str) -> float | None:
    values = [record[key] for record in records if key in record]
    if not values:
        return None
    if len(values) != len(records):
        raise PilotDataError(f"{key} must be present for every record when supplied")
    if any(not isinstance(value, bool) for value in values):
        raise PilotDataError(f"{key} must contain boolean values")
    return sum(bool(value) for value in values) / len(values)


def _optional_nonnegative_total(records: Sequence[Mapping[str, Any]], key: str) -> int | None:
    values = [record[key] for record in records if key in record]
    if not values:
        return None
    if len(values) != len(records):
        raise PilotDataError(f"{key} must be present for every record when supplied")
    if any(isinstance(value, bool) or not isinstance(value, int) for value in values):
        raise PilotDataError(f"{key} must contain non-negative integers")
    if any(value < 0 for value in values):
        raise PilotDataError(f"{key} must contain non-negative integers")
    return sum(values)


def compute_metrics(records: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Return an auditable metrics report from double-labelled case records."""
    if not records:
        raise PilotDataError("at least one evaluation record is required")
    for index, record in enumerate(records):
        if not isinstance(record, Mapping):
            raise PilotDataError(f"record {index} must be an object")
    normalized = [dict(record) for record in records]
    for index, record in enumerate(normalized):
        if not record.get("case_id") or not record.get("control_id"):
            raise PilotDataError(f"record {index} requires case_id and control_id")
        _verdict(record.get("expert_a"), field=f"record {index}.expert_a")
        _verdict(record.get("expert_b"), field=f"record {index}.expert_b")
        _verdict(record.get("gold"), field=f"record {index}.gold")
        _verdict(record.get("system"), field=f"record {index}.system")
        system = record.get("system")
        if isinstance(system, Mapping) and "manual_review_required" in system:
            if not isinstance(system["manual_review_required"], bool):
                raise PilotDataError(
                    f"record {index}.system.manual_review_required must be boolean"
                )

    expert_a = _labels(normalized, "expert_a")
    expert_b = _labels(normalized, "expert_b")
    gold = _labels(normalized, "gold")
    system = _labels(normalized, "system")
    system_values = [
        record["system"] if isinstance(record["system"], Mapping) else {}
        for record in normalized
    ]
    system_evidence = [_span_set(record.get("system")) for record in normalized]
    gold_evidence = [_span_set(record.get("gold")) for record in normalized]
    system_missing = [_span_set(record.get("system_missing_elements", [])) for record in normalized]
    gold_missing = [_span_set(record.get("gold_missing_elements", [])) for record in normalized]
    evidence = _set_metrics(gold_evidence, system_evidence)
    missing = _set_metrics(gold_missing, system_missing)
    override_rate = _optional_rate(normalized, "review_override")
    external_egress_attempts = _optional_nonnegative_total(
        normalized, "external_egress_attempts"
    )
    def measurements(key: str) -> list[float]:
        values = [record[key] for record in normalized if key in record]
        if values and any(isinstance(value, bool) for value in values):
            raise PilotDataError("time measurements must be numeric")
        try:
            numbers = [float(value) for value in values]
        except (TypeError, ValueError) as exc:
            raise PilotDataError("time measurements must be numeric") from exc
        if any(not math.isfinite(value) for value in numbers):
            raise PilotDataError("time measurements must be finite")
        return numbers

    baseline = measurements("baseline_seconds")
    current = measurements("system_seconds")
    if any(value < 0 for value in baseline + current):
        raise PilotDataError("time measurements cannot be negative")
    if baseline or current:
        if len(baseline) != len(normalized) or len(current) != len(normalized):
            raise PilotDataError("baseline_seconds and system_seconds must cover every record")
        baseline_total = sum(baseline)
        current_total = sum(current)
        time_reduction = (
            (baseline_total - current_total) / baseline_total if baseline_total else None
        )
    else:
        baseline_total = current_total = time_reduction = None

    parser_rates = {
        "m01_parse_success_rate": _optional_rate(normalized, "parse_success"),
        "m03_locator_valid_rate": _optional_rate(normalized, "locator_valid"),
    }
    omissions = [
        record["critical_silent_omissions"]
        for record in normalized
        if "critical_silent_omissions" in record
    ]
    if omissions and len(omissions) != len(normalized):
        raise PilotDataError("critical_silent_omissions must cover every record when supplied")
    if any(isinstance(value, bool) or not isinstance(value, int) for value in omissions):
        raise PilotDataError("critical_silent_omissions must be non-negative integers")
    if any(value < 0 for value in omissions):
        raise PilotDataError("critical_silent_omissions must be non-negative integers")

    result = {
        "schema": "ksecproof-pilot-metrics-v1",
        "records": len(normalized),
        "inter_rater": {
            "raw_agreement": sum(
                left == right for left, right in zip(expert_a, expert_b, strict=True)
            )
            / len(normalized),
            "cohen_kappa": cohen_kappa(expert_a, expert_b),
            "labels": {"expert_a": expert_a, "expert_b": expert_b},
        },
        "verdict": {
            "macro_f1": macro_f1(gold, system),
            "coverage": sum(value != "UNDETERMINED" for value in system) / len(system),
            "dangerous_false_compliant_rate": sum(
                actual in {"PARTIAL", "NON_COMPLIANT"} and guess == "COMPLIANT"
                for actual, guess in zip(gold, system, strict=True)
            )
            / len(system),
        },
        "evidence_link": evidence,
        "missing_evidence": missing,
        "operations": {
            "manual_review_rate": sum(
                value == "UNDETERMINED"
                or bool(system_value.get("manual_review_required", False))
                for value, system_value in zip(system, system_values, strict=True)
            )
            / len(system),
            "baseline_seconds": baseline_total,
            "system_seconds": current_total,
            "time_reduction": time_reduction,
            "override_rate": override_rate,
        },
        "parser": {
            **parser_rates,
            "m02_critical_silent_omissions": sum(int(value) for value in omissions)
            if omissions
            else None,
        },
        "security": {"external_egress_attempts": external_egress_attempts},
    }
    validate_schema("pilot-metrics-v1.schema.json", result)
    return result
