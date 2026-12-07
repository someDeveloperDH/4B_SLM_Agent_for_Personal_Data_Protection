"""One output-format retry shared by original and adapted model evaluation."""

from Defender.task_generation import TASK_VERSION, validate_generation

RETRY_HINTS = {
    "Invalid generated item.": "Every item must include section, fact, text, and evidence_ids. Write a concrete Korean explanation in text for each item, including corrections.",
    "Duplicate generated section and fact.": "Return each section and fact pair only once.",
    "Invalid generated section or fact code.": "Use allowed sections and copy fact codes from fact_codes.",
    "Invalid generated evidence reference.": "Cite only IDs from this case's evidence.",
    "Invalid generated text length or type.": "Use a Korean text string of 8 to 180 characters per item.",
    "Report must include every required section.": "Return all four required report sections.",
    "Report must include each required section exactly once.": "Return each of the four report sections exactly once.",
}


def with_output_retry(invoke, *, on_retry=None):
    def evaluate(role, spec, payload):
        if payload.get("task_version") != TASK_VERSION or role not in ("investigator", "responder", "reporter", "reviewer"):
            return invoke(role, spec, payload)
        try:
            return validate_generation(role, invoke(role, spec, payload), payload)
        except (ValueError, TypeError, KeyError) as exc:
            if str(exc) == "Role input exceeds 1,024 tokens." or str(exc).startswith("Adapter changed:"):
                raise
            if on_retry is not None:
                on_retry(exc)
            hint = RETRY_HINTS.get(str(exc), "Match the exact JSON shape and field types in the instructions.")
            return invoke(role, spec, {**payload, "output_format_retry": hint})

    return evaluate
