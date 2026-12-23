"""CLI rehydration tests — Longinus Protocol v2.8 (Loop 3C)."""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CLI = ROOT / "longinus_cli.py"


def _snapshot(root: Path) -> tuple[list[str], dict[str, tuple[str, int]]]:
    dirs: list[str] = []
    files: dict[str, tuple[str, int]] = {}
    if not root.exists():
        return dirs, files
    for path in sorted(root.rglob("*")):
        rel = path.relative_to(root).as_posix()
        if path.is_dir():
            dirs.append(rel)
        elif path.is_file():
            st = path.stat()
            files[rel] = (hashlib.sha256(path.read_bytes()).hexdigest(), st.st_mtime_ns)
    return dirs, files


def _run_cli(args: list[str], cwd: Path | None = None, input_text: str | None = None):
    env = dict(os.environ)
    env["PYTHONUTF8"] = "1"
    return subprocess.run(
        [sys.executable, str(CLI), *args],
        cwd=str(cwd or ROOT),
        input=input_text,
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=env,
    )


def _parse_output(stdout: str) -> tuple[str, dict]:
    lines = stdout.splitlines()
    summary_line = lines[-1]
    prefix = "[REIDRATAR] "
    assert summary_line.startswith(prefix), summary_line
    summary = json.loads(summary_line[len(prefix):])
    restored = "\n".join(lines[:-1])
    return restored, summary


class TestRehydrateCLI(unittest.TestCase):
    def test_round_trip_cli_with_case_and_space_variations(self):
        note = (
            "Maria Silva works at Acme Corp. "
            "CPF: 111.444.777-35. Email: maria@example.com."
        )
        with tempfile.TemporaryDirectory() as tmp:
            note_path = Path(tmp) / "note.md"
            note_path.write_text(note, encoding="utf-8")
            out = _run_cli([
                "reidratar", str(note_path),
                "--response-text",
                "Contact <person_01> at < ORG_01 >; CPF <CPF_01>; email <email_01>.",
            ])
            self.assertEqual(out.returncode, 0, out.stderr)
            restored, summary = _parse_output(out.stdout)
            self.assertEqual(
                restored,
                "Contact Maria Silva at Acme Corp; CPF 111.444.777-35; email maria@example.com.",
            )
            self.assertEqual(summary["restored_count"], 4)
            self.assertEqual(summary["unknown_tokens"], [])

    def test_response_file_and_stdin_note(self):
        note = "Maria Silva works at Acme Corp. CPF: 111.444.777-35."
        with tempfile.TemporaryDirectory() as tmp:
            response_path = Path(tmp) / "llm_response.txt"
            response_path.write_text("Owner: <PERSON_01> / <cpf_01>", encoding="utf-8")
            out = _run_cli(
                ["reidratar", "-", "--response-file", str(response_path)],
                input_text=note,
            )
            self.assertEqual(out.returncode, 0, out.stderr)
            restored, summary = _parse_output(out.stdout)
            self.assertEqual(restored, "Owner: Maria Silva / 111.444.777-35")
            self.assertEqual(summary["restored_count"], 2)
            self.assertEqual(summary["unknown_tokens"], [])

    def test_hallucinated_token_non_strict_and_strict_no_leak(self):
        note = "Maria Silva works at Acme Corp."
        response = "Contact <PERSON_01> at <PERSON_99>."
        with tempfile.TemporaryDirectory() as tmp:
            note_path = Path(tmp) / "note.md"
            note_path.write_text(note, encoding="utf-8")

            out = _run_cli([
                "reidratar", str(note_path),
                "--response-text", response,
            ])
            self.assertEqual(out.returncode, 0, out.stderr)
            restored, summary = _parse_output(out.stdout)
            self.assertEqual(restored, "Contact Maria Silva at <PERSON_99>.")
            self.assertEqual(summary["unknown_tokens"], ["<PERSON_99>"])
            self.assertNotIn("Maria Silva", out.stdout.splitlines()[-1])

            strict = _run_cli([
                "reidratar", str(note_path),
                "--response-text", response,
                "--strict",
            ])
            self.assertNotEqual(strict.returncode, 0)
            self.assertIn("ERROR", strict.stderr)
            self.assertIn("strict", strict.stderr.lower())
            self.assertNotIn("Maria Silva", strict.stdout)
            self.assertNotIn("Maria Silva", strict.stderr)
            strict_summary = json.loads(strict.stdout.splitlines()[-1][len("[REIDRATAR] "):])
            self.assertIn("<PERSON_99>", strict_summary["unknown_tokens"])
            self.assertNotIn("Maria Silva", json.dumps(strict_summary))

    def test_rehydrate_no_disk_writes(self):
        note = "Maria Silva works at Acme Corp. CPF: 111.444.777-35."
        with tempfile.TemporaryDirectory() as tmp:
            workspace = Path(tmp) / "workspace"
            workspace.mkdir()
            note_path = workspace / "note.md"
            note_path.write_text(note, encoding="utf-8")
            base = workspace / "node"
            (base / "config").mkdir(parents=True)
            (base / "brain_publico").mkdir(parents=True)
            (base / "quarentena").mkdir(parents=True)
            (base / "config" / "ingest_state.json").write_text('{"sentinel": true}\n', encoding="utf-8")
            (base / "brain_publico" / "existing.md").write_text("keep\n", encoding="utf-8")
            (base / "quarentena" / "existing.lng").write_text("keep\n", encoding="utf-8")

            before = _snapshot(workspace)
            out = _run_cli([
                "reidratar", str(note_path),
                "--response-text", "Owner <PERSON_01> CPF <CPF_01>",
                "--base-dir", str(base),
            ], cwd=workspace)
            after = _snapshot(workspace)

            self.assertEqual(out.returncode, 0, out.stderr)
            self.assertEqual(before, after, "rehydrate must not persist map/session files")
            restored, summary = _parse_output(out.stdout)
            self.assertEqual(restored, "Owner Maria Silva CPF 111.444.777-35")
            self.assertEqual(summary["restored_count"], 2)


if __name__ == "__main__":
    unittest.main()
