import unittest
from types import SimpleNamespace as NS

from soc_copilot.agent import investigate
from soc_copilot.detect import analyze


def read(path):
    with open(path) as handle:
        return handle.readlines()


def failed(minute):
    return f"Dec  8 10:{minute:02d}:00 h sshd[1]: Failed password for a from 203.0.113.9 port 1 ssh2"


class DetectionTests(unittest.TestCase):
    def test_sample_incident(self):
        findings = analyze(read("samples/auth.log") + read("samples/access.log"))
        self.assertEqual(findings[0].severity, "critical")
        self.assertEqual(len(findings), 6)
        self.assertNotIn("192.0.2.10", [f.source for f in findings])

    def test_slow_failures_are_not_brute_force(self):
        self.assertEqual(analyze([failed(m) for m in range(0, 60, 10)]), [])

    def test_agent_runs_tool_then_answers(self):
        replies = [
            NS(stop_reason="tool_use", content=[NS(type="tool_use", id="1", name="search_logs", input={"text": "root"})]),
            NS(stop_reason="end_turn", content=[NS(type="text", text="done")]),
        ]
        client = NS(messages=NS(create=lambda **_: replies.pop(0)))
        self.assertEqual(investigate(["root login\n"], [], client), "done")


if __name__ == "__main__":
    unittest.main()
