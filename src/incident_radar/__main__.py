"""Allow execution via `python -m incident_radar`."""

from incident_radar.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
