import argparse

from .detect import analyze, report


def main():
    parser = argparse.ArgumentParser(prog="soc_copilot", description="Investigate security logs.")
    parser.add_argument("logs", nargs="+", help="log files to analyse")
    parser.add_argument("--ai", action="store_true", help="add an AI investigation (needs ANTHROPIC_API_KEY)")
    args = parser.parse_args()

    lines = []
    for path in args.logs:
        with open(path, encoding="utf-8", errors="replace") as handle:
            lines += handle.readlines()

    findings = analyze(lines)
    print(report(findings))

    if args.ai:
        from .agent import investigate
        print("\n# AI Investigation\n")
        print(investigate(lines, findings))


if __name__ == "__main__":
    main()
