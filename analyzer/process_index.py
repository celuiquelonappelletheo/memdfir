"""Session-local counts for the process explorer. No evidence database on disk."""
from collections import Counter
import sqlite3
from weakref import finalize


class ProcessIndex:
    def __init__(self):
        self.db = sqlite3.connect(":memory:")
        finalize(self, self.db.close)
        self.db.execute("PRAGMA temp_store=MEMORY")
        self.db.execute("""
            CREATE TABLE summary (
                plugin TEXT, pid TEXT, matches INTEGER, hint TEXT,
                PRIMARY KEY (plugin, pid)
            ) WITHOUT ROWID
        """)
        self.versions = {}

    @staticmethod
    def version(path):
        if path.is_symlink() or path.parent.is_symlink() or not path.is_file():
            raise ValueError(f"Invalid export path: {path.name}")
        info = path.stat()
        return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns

    def summary(self, case, source, pid):
        path = case.files.get(source)
        if path is None:
            return None
        version = self.version(path)
        if version != self.versions.get(source):
            counts = Counter()
            names = {}
            for row in case.records(source):
                key = str(row.get("PID", row.get("Pid")))
                if not key.isascii() or not key.isdecimal():
                    continue
                counts[key] += 1
                if key not in names:
                    hint = row.get("Process") or row.get("Owner")
                    names[key] = str(hint)[:256] if hint else None
            if version != self.version(path):
                raise ValueError("Export changed while reading. Reopen the investigation.")
            with self.db:
                self.db.execute("DELETE FROM summary WHERE plugin = ?", (source,))
                self.db.executemany("INSERT INTO summary VALUES (?, ?, ?, ?)",
                                    ((source, k, v, names[k]) for k, v in counts.items()))
            self.versions[source] = version
        return self.db.execute("SELECT matches, hint FROM summary WHERE plugin = ? AND pid = ?",
                               (source, str(pid))).fetchone()
