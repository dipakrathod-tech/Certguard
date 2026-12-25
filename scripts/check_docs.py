from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path
from urllib.parse import unquote

REPO_ROOT = Path(__file__).resolve().parent.parent
ROOT_DOCS = (
    "README.md",
    "CONTRIBUTING.md",
    "SECURITY.md",
    "CODE_OF_CONDUCT.md",
    "CHANGELOG.md",
)
FORBIDDEN_TOKENS = (
    "<MIT or Apache-2.0>",
    "<email",
    "INSERT CONTACT METHOD",
    "In review for",
    "c04c746",
)
UNBACKED_BADGE_TOKENS = ("pypi", "codecov", "coveralls", "/releases/tag/")

_FENCE_RE = re.compile(r"^\s{0,3}(`{3,}|~{3,})")
_HEADING_RE = re.compile(r"^\s{0,3}#{1,6}\s+(.*?)\s*#*\s*$")
_INLINE_CODE_RE = re.compile(r"(`+)(?!`)(.+?)(?<!`)\1(?!`)")
_LINK_RE = re.compile(r"(!?)\[[^\]]*\]\(([^)]+)\)")
_HTML_IMG_SRC_RE = re.compile(r"<img\b[^>]*\bsrc=[\"']([^\"']+)[\"']", re.IGNORECASE)
_HTML_SOURCE_SRCSET_RE = re.compile(
    r"<source\b[^>]*\bsrcset=[\"']([^\"']+)[\"']",
    re.IGNORECASE,
)
_HTML_A_HREF_RE = re.compile(r"<a\b[^>]*\bhref=[\"']([^\"']+)[\"']", re.IGNORECASE)
_MD_LINK_TEXT_RE = re.compile(r"\[([^\]]+)\]\([^)]+\)")
_WORKFLOW_BADGE_RE = re.compile(
    r"^https://github\.com/dipakrathod-tech/Certguard/actions/workflows/"
    r"([^/?#]+)/badge\.svg(?:\?[^#]*)?(?:#.*)?$"
)


def _iter_docs(root: Path) -> list[Path]:
    docs: list[Path] = []
    for rel in ROOT_DOCS:
        candidate = root / rel
        if candidate.is_file():
            docs.append(candidate)
    for folder in ("docs", ".github"):
        base = root / folder
        if base.is_dir():
            docs.extend(sorted(base.rglob("*.md")))
    return docs


def _iter_prose_lines(text: str) -> list[tuple[int, str]]:
    lines: list[tuple[int, str]] = []
    fence_char = ""
    fence_len = 0
    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        match = _FENCE_RE.match(raw_line)
        if fence_char:
            if match:
                marker = match.group(1)
                if marker[0] == fence_char and len(marker) >= fence_len:
                    fence_char = ""
                    fence_len = 0
            continue
        if match:
            marker = match.group(1)
            fence_char = marker[0]
            fence_len = len(marker)
            continue
        lines.append((lineno, raw_line))
    return lines


def _github_slug(heading_text: str) -> str:
    text = _MD_LINK_TEXT_RE.sub(r"\1", heading_text)
    text = _INLINE_CODE_RE.sub(r"\2", text)
    text = text.strip().lower()
    cleaned = "".join(ch for ch in text if ch.isalnum() or ch in {" ", "-", "_"})
    return cleaned.replace(" ", "-")


def _heading_anchors(path: Path, cache: dict[Path, set[str]]) -> set[str]:
    resolved = path.resolve()
    cached = cache.get(resolved)
    if cached is not None:
        return cached
    anchors: set[str] = set()
    counts: dict[str, int] = {}
    text = resolved.read_text(encoding="utf-8")
    for _, line in _iter_prose_lines(text):
        match = _HEADING_RE.match(line)
        if not match:
            continue
        base = _github_slug(match.group(1))
        if not base:
            continue
        seen = counts.get(base, 0)
        counts[base] = seen + 1
        anchors.add(base if seen == 0 else f"{base}-{seen}")
    cache[resolved] = anchors
    return anchors


def _extract_target(raw_target: str) -> str:
    target = raw_target.strip()
    if target.startswith("<") and ">" in target:
        return target[1 : target.index(">")].strip()
    parts = target.split(None, 1)
    return parts[0] if parts else ""


def _is_external(target: str) -> bool:
    lower = target.lower()
    return lower.startswith(("http://", "https://", "mailto:", "tel:", "data:"))


def _iter_html_asset_targets(line: str) -> list[str]:
    targets: list[str] = []
    for match in _HTML_IMG_SRC_RE.finditer(line):
        targets.append(match.group(1).strip())
    for match in _HTML_SOURCE_SRCSET_RE.finditer(line):
        for candidate in match.group(1).split(","):
            parts = candidate.strip().split(None, 1)
            if parts:
                targets.append(parts[0])
    for match in _HTML_A_HREF_RE.finditer(line):
        targets.append(match.group(1).strip())
    return targets


def _check_badge(
    root: Path,
    rel_doc: Path,
    lineno: int,
    url: str,
    violations: list[str],
) -> None:
    workflow_match = _WORKFLOW_BADGE_RE.match(url)
    if workflow_match:
        workflow_file = workflow_match.group(1)
        workflow_path = root / ".github" / "workflows" / workflow_file
        if not workflow_path.is_file():
            violations.append(
                f"{rel_doc}:{lineno}: workflow badge references missing file "
                f".github/workflows/{workflow_file}"
            )
        return
    lower = url.lower()
    for token in UNBACKED_BADGE_TOKENS:
        if token in lower:
            violations.append(
                f"{rel_doc}:{lineno}: unbacked badge URL contains '{token}': {url}"
            )


def _check_relative_link(
    root: Path,
    doc: Path,
    rel_doc: Path,
    lineno: int,
    target: str,
    anchor_cache: dict[Path, set[str]],
    violations: list[str],
) -> None:
    path_part, sep, fragment_part = target.partition("#")
    decoded_path = unquote(path_part)
    decoded_fragment = unquote(fragment_part)

    if decoded_path:
        if decoded_path.startswith("/"):
            dest = (root / decoded_path.lstrip("/")).resolve()
        else:
            dest = (doc.parent / decoded_path).resolve()
        if not dest.exists():
            violations.append(
                f"{rel_doc}:{lineno}: broken relative link target '{target}'"
            )
            return
    else:
        dest = doc.resolve()

    if sep and decoded_fragment:
        if not dest.is_file() or dest.suffix.lower() != ".md":
            return
        anchors = _heading_anchors(dest, anchor_cache)
        if decoded_fragment not in anchors:
            violations.append(
                f"{rel_doc}:{lineno}: broken heading anchor '#{fragment_part}' "
                f"in '{target}'"
            )


def check_docs(root: Path) -> tuple[int, list[str]]:
    docs = _iter_docs(root)
    anchor_cache: dict[Path, set[str]] = {}
    violations: list[str] = []
    readme_resolved = (root / "README.md").resolve()

    for doc in docs:
        rel_doc = doc.relative_to(root)
        is_readme = doc.resolve() == readme_resolved
        text = doc.read_text(encoding="utf-8")
        for lineno, raw_line in _iter_prose_lines(text):
            line = _INLINE_CODE_RE.sub("", raw_line)
            for token in FORBIDDEN_TOKENS:
                if token in line:
                    violations.append(
                        f"{rel_doc}:{lineno}: unfilled template token '{token}'"
                    )
            for match in _LINK_RE.finditer(line):
                is_image = match.group(1) == "!"
                target = _extract_target(match.group(2))
                if not target:
                    continue
                if is_image and is_readme and _is_external(target):
                    _check_badge(root, rel_doc, lineno, target, violations)
                    continue
                if _is_external(target):
                    continue
                _check_relative_link(
                    root,
                    doc,
                    rel_doc,
                    lineno,
                    target,
                    anchor_cache,
                    violations,
                )
            for html_target in _iter_html_asset_targets(line):
                if is_readme and _is_external(html_target):
                    _check_badge(root, rel_doc, lineno, html_target, violations)
                    continue
                if _is_external(html_target):
                    continue
                _check_relative_link(
                    root,
                    doc,
                    rel_doc,
                    lineno,
                    html_target,
                    anchor_cache,
                    violations,
                )

    return len(docs), violations


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Validate local Markdown links, README badges, and placeholders."
    )
    parser.add_argument("--root", type=Path, default=REPO_ROOT)
    args = parser.parse_args(argv)
    root = args.root.resolve()
    count, violations = check_docs(root)
    if violations:
        for item in violations:
            print(item, file=sys.stderr)
        return 1
    print(f"check_docs: ok ({count} markdown files checked)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
