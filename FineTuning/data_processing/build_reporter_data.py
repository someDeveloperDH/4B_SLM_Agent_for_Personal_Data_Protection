"""Generate Gemma report field fidelity examples."""

from .role_cases import downstream_input, main, report_output


def convert(incident, index):
    payload = downstream_input("reporter", incident)
    chosen = report_output(payload["proposed"], payload["server_action"], payload["response"])
    yield "copy-authoritative-fields", payload, chosen


if __name__ == "__main__":
    main("reporter", convert)
