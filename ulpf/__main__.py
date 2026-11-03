"""
One entry point for everything ULPF can do:  python -m ulpf <command> [options]

  ingest     send a log file or folder through the pipeline
  reprocess  retry quarantined events (after fixing a mapping or source setting)
  export     write Bronze/Silver/Gold as Parquet files
  learn      learn how to read an unknown-format log source from sample lines

Each command takes its own options; add --help after the command to see them.
In Docker this is the container's entry point:  docker run ... ulpf ingest --path <file>
"""
import runpy
import sys

COMMANDS = {
    "ingest": "ulpf.ingestion.file_ingest",
    "reprocess": "ulpf.orchestrator.reprocess",
    "export": "ulpf.sinks.parquet_export",
    "learn": "ulpf.parsers.unknown_profile",
}


def main() -> None:
    command = sys.argv[1] if len(sys.argv) > 1 else None
    if command in (None, "-h", "--help", "help"):
        print(__doc__.strip())
        return
    if command not in COMMANDS:
        sys.exit(f"Unknown command '{command}'. Choose one of: {', '.join(COMMANDS)}  (or --help)")
    sys.argv = [f"ulpf {command}"] + sys.argv[2:]   # so each command's own --help shows the right name
    runpy.run_module(COMMANDS[command], run_name="__main__")


if __name__ == "__main__":
    main()
