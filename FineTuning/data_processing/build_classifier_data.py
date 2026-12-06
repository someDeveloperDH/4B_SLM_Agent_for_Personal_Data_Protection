"""Generate CyberSecQwen incident type, channel and disclosure examples."""

from .role_cases import downstream_input, main


def convert(incident, index):
    yield "classify-verified-observations", downstream_input("classifier", incident), incident.classification


if __name__ == "__main__":
    main("classifier", convert)
