"""Output validation and constrained decoding for LLM responses."""

import json
import re
from collections.abc import Callable
from pathlib import PurePosixPath
from typing import Any, TypeVar

from pydantic import BaseModel, Field, ValidationError

T = TypeVar("T", bound=BaseModel)
MAX_MODEL_OUTPUT_CHARS = 1_000_000


# =============================================================================
# SCHEMAS FOR EACH BOT FUNCTION
# =============================================================================

ALLOWED_LABELS = {
    "bug",
    "feature",
    "docs",
    "security",
    "question",
    "duplicate",
    "wontfix",
    "good-first-issue",
    "help-wanted",
}


class TriageOutput(BaseModel):
    """Validated output for issue triage."""

    labels: list[str] = Field(min_length=1, max_length=3)
    confidence: float = Field(ge=0.0, le=1.0)
    reasoning: str = Field(min_length=1, max_length=500)

    def model_post_init(self, __context: Any) -> None:
        for label in self.labels:
            if label not in ALLOWED_LABELS:
                raise ValueError(f"Invalid label: {label}. Allowed: {ALLOWED_LABELS}")


class SummarizeOutput(BaseModel):
    """Validated output for issue summarization."""

    summary: str = Field(min_length=10, max_length=1000)
    key_points: list[str] = Field(min_length=0, max_length=5)
    status: str = Field(pattern=r"^(open|in-progress|resolved|stale)$")


class CodeGenOutput(BaseModel):
    """Validated output for code generation."""

    diff: str = Field(min_length=1)
    files_changed: list[str] = Field(min_length=1)
    description: str = Field(min_length=1, max_length=500)
    tests_included: bool = False


class QAOutput(BaseModel):
    """Validated output for Q&A."""

    answer: str = Field(min_length=1, max_length=2000)
    confidence: float = Field(ge=0.0, le=1.0)
    sources: list[str] = Field(default_factory=list)


class PrioritizeOutput(BaseModel):
    """Validated output for priority scoring."""

    priority: int = Field(ge=1, le=10)
    confidence: float = Field(ge=0.0, le=1.0)
    factors: list[str] = Field(default_factory=list)
    reasoning: str = Field(min_length=1, max_length=500)


# =============================================================================
# OUTPUT EXTRACTION
# =============================================================================


def extract_json(text: str) -> dict | None:
    """
    Extract JSON from LLM output, handling markdown code fences and extra text.

    Returns:
        Parsed dict or None if no valid JSON found
    """
    if not text or len(text) > MAX_MODEL_OUTPUT_CHARS:
        return None

    # Try direct parse first
    try:
        parsed = json.loads(text)
        return parsed if isinstance(parsed, dict) else None
    except json.JSONDecodeError:
        pass

    # Try to find JSON in markdown code fences
    fence_pattern = r"```(?:json)?\s*(\{.*?\})\s*```"
    matches = re.findall(fence_pattern, text, re.DOTALL)
    for match in matches:
        try:
            parsed = json.loads(match)
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            continue

    # Try to find any JSON-like object
    json_pattern = r"\{[^{}]*(?:\{[^{}]*\}[^{}]*)*\}"
    matches = re.findall(json_pattern, text, re.DOTALL)
    for match in matches:
        try:
            parsed = json.loads(match)
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            continue

    return None


def extract_diff(text: str) -> str | None:
    """Extract unified diff from LLM output."""
    if not text or len(text) > MAX_MODEL_OUTPUT_CHARS:
        return None

    # Look for diff in code fence
    for match in re.finditer(r"```(?:diff)?\s*(.*?)\s*```", text, re.DOTALL):
        candidate = match.group(1).strip()
        if candidate.startswith(("--- ", "diff --git ")):
            return candidate

    # Look for raw diff
    if text.strip().startswith(("--- ", "diff --git ")):
        return text.strip()

    return None


# =============================================================================
# VALIDATION FUNCTIONS
# =============================================================================


def validate_output(
    raw_output: str, model_class: type[T], extractor: Callable[[str], dict | None] = extract_json
) -> T | None:
    """
    Generic validation function.

    Args:
        raw_output: Raw LLM response text
        model_class: Pydantic model class to validate against
        extractor: Function to extract structured data from raw text

    Returns:
        Validated model instance or None if validation fails
    """
    try:
        data = extractor(raw_output)
        if data is None:
            return None
        return model_class(**data)
    except (ValidationError, TypeError, ValueError):
        return None


def validate_triage_output(raw_output: str) -> TriageOutput | None:
    """Validate triage LLM output."""
    return validate_output(raw_output, TriageOutput)


def validate_summarize_output(raw_output: str) -> SummarizeOutput | None:
    """Validate summarize LLM output."""
    return validate_output(raw_output, SummarizeOutput)


def validate_code_gen_output(raw_output: str) -> CodeGenOutput | None:
    """Validate code generation LLM output."""
    diff = extract_diff(raw_output)
    if not diff:
        return None

    # Try to extract other fields from JSON
    parsed = extract_json(raw_output) or {}
    files_changed = _extract_diff_paths(diff)
    if not files_changed:
        return None

    data = {
        "diff": diff,
        "files_changed": files_changed,
        "description": parsed.get("description", "Generated code change"),
        "tests_included": parsed.get("tests_included", False),
    }
    return validate_output(
        json.dumps(data),
        CodeGenOutput,
        extractor=lambda value: json.loads(value),
    )


def _extract_diff_paths(diff: str) -> list[str]:
    """Return safe relative paths named by unified diff headers."""
    paths = []
    for line in diff.splitlines():
        match = re.match(r"^(?:\+\+\+ b/|--- a/)(.+?)\s*$", line)
        if not match:
            continue
        path = match.group(1)
        parsed_path = PurePosixPath(path)
        if (
            path == "/dev/null"
            or "\\" in path
            or ":" in path
            or parsed_path.is_absolute()
            or any(part in {"", ".", ".."} for part in parsed_path.parts)
        ):
            continue
        if path not in paths:
            paths.append(path)
    return paths


def validate_qa_output(raw_output: str) -> QAOutput | None:
    """Validate Q&A LLM output."""
    return validate_output(raw_output, QAOutput)


def validate_prioritize_output(raw_output: str) -> PrioritizeOutput | None:
    """Validate prioritize LLM output."""
    return validate_output(raw_output, PrioritizeOutput)


# =============================================================================
# FALLBACK RESPONSES
# =============================================================================


class FallbackResponse:
    """Safe fallback responses when validation fails."""

    @staticmethod
    def triage() -> dict:
        return {
            "labels": ["question"],
            "confidence": 0.1,
            "reasoning": "Validation failed - defaulting to question label",
            "fallback": True,
        }

    @staticmethod
    def summarize() -> dict:
        return {
            "summary": "Unable to generate summary due to validation error.",
            "key_points": [],
            "status": "open",
            "fallback": True,
        }

    @staticmethod
    def code_gen() -> dict:
        return {
            "diff": "",
            "files_changed": [],
            "description": "Code generation failed validation",
            "tests_included": False,
            "fallback": True,
        }

    @staticmethod
    def qa() -> dict:
        return {
            "answer": "I'm unable to answer that question at the moment.",
            "confidence": 0.0,
            "sources": [],
            "fallback": True,
        }

    @staticmethod
    def prioritize() -> dict:
        return {
            "priority": 5,
            "confidence": 0.1,
            "factors": [],
            "reasoning": "Validation failed - defaulting to medium priority",
            "fallback": True,
        }


# =============================================================================
# CONSTRAINED DECODING HELPERS
# =============================================================================


def build_json_schema(model_class: type[BaseModel]) -> dict:
    """Generate JSON schema for constrained decoding (OpenAI response_format, etc.)."""
    return model_class.model_json_schema()


def build_grammar_for_labels() -> str:
    """Build a grammar constraint for allowed labels (for llama.cpp, guidance, etc.)."""
    labels_str = " | ".join(f'"{label}"' for label in sorted(ALLOWED_LABELS))
    return (
        'root ::= "{" "labels" ":" "[" label ("," label)* "]" "," '
        '"confidence" ":" number "}"\n'
        f"label ::= {labels_str}\n"
        'number ::= [0-9]+ "." [0-9]+\n'
    )


# OpenAI response_format for structured output
OPENAI_TRIAGE_FORMAT = {
    "type": "json_schema",
    "json_schema": {
        "name": "triage_output",
        "strict": True,
        "schema": {
            "type": "object",
            "properties": {
                "labels": {
                    "type": "array",
                    "items": {"type": "string", "enum": sorted(ALLOWED_LABELS)},
                    "minItems": 1,
                    "maxItems": 3,
                },
                "confidence": {"type": "number", "minimum": 0, "maximum": 1},
                "reasoning": {"type": "string", "maxLength": 500},
            },
            "required": ["labels", "confidence", "reasoning"],
            "additionalProperties": False,
        },
    },
}


if __name__ == "__main__":
    # Test validation
    test_outputs = [
        '{"labels": ["bug", "security"], "confidence": 0.95, "reasoning": "Clear security bug"}',
        '{"labels": ["invalid-label"], "confidence": 0.9, "reasoning": "Test"}',
        (
            '```json\n{"labels": ["feature"], "confidence": 0.8, '
            '"reasoning": "New feature request"}\n```'
        ),
        "Not JSON at all",
        '{"labels": ["bug"], "confidence": 1.5, "reasoning": "Invalid confidence"}',
    ]

    for i, out in enumerate(test_outputs):
        print(f"\n--- Test {i + 1} ---")
        result = validate_triage_output(out)
        if result:
            print(f"Valid: {result.model_dump()}")
        else:
            print(f"Invalid -> Fallback: {FallbackResponse.triage()}")
