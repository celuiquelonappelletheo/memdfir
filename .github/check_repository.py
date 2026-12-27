"""Check the staged tree without printing potentially sensitive content."""
from pathlib import PurePosixPath
import re
import subprocess


def git(*args):
    return subprocess.check_output(["git", *args])


approved_data = {
    "examples/demo/image.vmem_netscan.json",
    "examples/plugins.json",
    "analyzer/connector/elk/kibana/assets/index_template_memory_dfir.json",
    "analyzer/connector/elk/kibana/assets/pstree_vega.json",
    "analyzer/connector/elk/kibana/assets/dashboards/investigation.ndjson",
}
secrets = re.compile(
    rb"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----|gh[pousr]_[A-Za-z0-9]{36,}"
    rb"|github_pat_[A-Za-z0-9_]{60,}|https?://[^/\s:@]+:[^/\s@]+@"
    rb"|(?m:^(?:ELASTIC|KIBANA)_(?:PASSWORD|API_KEY)[ \t]*=[ \t]*[^\s#]{12,})"
)
files = git("ls-files", "-z").decode().split("\0")[:-1]
for name in files:
    path = PurePosixPath(name.lower())
    if name not in approved_data and name != ".env.example" and (
        path.name.startswith(".env")
        or path.suffix in {".json", ".jsonl", ".ndjson", ".log", ".vmem", ".vmsn", ".vmss",
                           ".raw", ".mem", ".dmp", ".zip", ".7z", ".pem", ".key", ".pfx", ".p12"}
        or path.parts[0] in {"input", "output", "logs", ".verify_dfir"}
    ):
        raise SystemExit(f"Review restricted path: {name!r}")
    if int(git("cat-file", "-s", ":" + name)) > 2_000_000:
        raise SystemExit(f"Review large file: {name!r}")
    if secrets.search(git("show", ":" + name)):
        raise SystemExit(f"Review potential credential in {name!r}")
print(f"Checked {len(files)} tracked files.")
