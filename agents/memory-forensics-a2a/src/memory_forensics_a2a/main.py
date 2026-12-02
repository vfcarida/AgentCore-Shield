"""Entrypoint: `python -m memory_forensics_a2a.main` (run under `opentelemetry-instrument`)."""

from strands_agentcore_shield.specialist_runtime import run_specialist

from .definition import DEFINITION


def main() -> None:
    """Load configuration from SSM and serve the agent on 0.0.0.0:9000."""
    run_specialist(DEFINITION)


if __name__ == "__main__":
    main()
