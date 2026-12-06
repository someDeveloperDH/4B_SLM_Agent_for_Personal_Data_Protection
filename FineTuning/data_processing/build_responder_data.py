"""Generate Qwen record-versus-investigate examples."""

from .role_cases import downstream_input, follow_up, main


def convert(incident, index):
    yield "choose-follow-up", downstream_input("responder", incident), follow_up(incident)


if __name__ == "__main__":
    main("responder", convert)
