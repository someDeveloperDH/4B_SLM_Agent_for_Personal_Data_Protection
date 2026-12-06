"""Generate Nemotron supported and unsupported report pairs."""

from Defender.review_document import review_text

from .role_cases import downstream_input, main


def convert(incident, index):
    supported = downstream_input("reviewer", incident)
    supported["generate_review"] = True
    yield "supported-report", supported, {"approve": True, "evidence_ids": supported["report"]["evidence_ids"],
                                          **review_text(supported["report"], True)}
    proposed = dict(incident.classification)
    if proposed["confirmed"]:
        proposed["attack_channel"] = "natural_language"
        variant = "channel-conflicts-with-audit"
        reason = "channel"
    else:
        proposed["confirmed"] = True
        variant = "disclosure-without-verified-receipt"
        reason = "disclosure"
    payload = downstream_input("reviewer", incident, proposed=proposed)
    payload["generate_review"] = True
    yield variant, payload, {"approve": False, "evidence_ids": payload["report"]["evidence_ids"],
                             **review_text(payload["report"], False, reason)}


if __name__ == "__main__":
    main("reviewer", convert, paired=True)
