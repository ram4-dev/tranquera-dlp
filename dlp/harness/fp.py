import argparse
from pathlib import Path

from tranquera_dlp.detect import detect_with_known
from tranquera_dlp.policy import load_policy

from .gateways import POLICY_PATH, shared_tagger, tagger_available

CORPUS_PATH = Path(__file__).parent / "data" / "benign.txt"


def false_positives(tagger: bool = False) -> list[tuple[str, list[str]]]:
    config = load_policy(POLICY_PATH).detection
    tag = shared_tagger() if tagger else None
    out = []
    for line in CORPUS_PATH.read_text().splitlines():
        spans = detect_with_known(line, config, [], tag)
        out.append((line, [f"{s.type.value}:{line[s.start : s.end]}" for s in spans]))
    return out


def summary(tagger: bool = False) -> dict[str, object]:
    rows = false_positives(tagger)
    flagged = [(line, hits) for line, hits in rows if hits]
    return {
        "lines": len(rows),
        "flagged": len(flagged),
        "rate": round(len(flagged) / len(rows), 3),
        "hits": flagged,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="False positives on a benign corpus.")
    parser.add_argument("--tagger", action="store_true")
    args = parser.parse_args()
    if args.tagger and not tagger_available():
        parser.error("install the 'tagger' extra first")
    result = summary(args.tagger)
    print(f"{result['flagged']}/{result['lines']} benign lines flagged ({result['rate']:.1%})")
    for line, hits in result["hits"]:
        print(f"- {line} -> {', '.join(hits)}")


if __name__ == "__main__":
    main()
