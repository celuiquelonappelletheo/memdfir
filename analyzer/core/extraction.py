"""Run Volatility 3 in a separate process for each required Windows plugin."""
from concurrent.futures import ThreadPoolExecutor
from analyzer.diagnostics import plugin_issue, problem
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

TRIAGE_PLUGINS = {
    "info": "windows.info.Info",
    "netscan": "windows.netscan.NetScan",
    "malfind": "windows.malware.malfind.Malfind",
    "pslist": "windows.pslist.PsList",
    "psscan": "windows.psscan.PsScan",
    "psxview": "windows.malware.psxview.PsXView",
    "pstree": "windows.pstree.PsTree",
    "registry.hivelist": "windows.registry.hivelist.HiveList",
    "registry.hivescan": "windows.registry.hivescan.HiveScan",
    "registry.userassist": "windows.registry.userassist.UserAssist",
    "scheduled_tasks": "windows.registry.scheduled_tasks.ScheduledTasks",
}


# Additional artifacts for raw ingestion and analyst-led investigations.
PLUGINS = {
    **TRIAGE_PLUGINS,
    "bigpools": "windows.bigpools.BigPools",
    "callbacks": "windows.callbacks.Callbacks",
    "cmdline": "windows.cmdline.CmdLine",
    "cmdscan": "windows.cmdscan.CmdScan",
    "consoles": "windows.consoles.Consoles",
    "deskscan": "windows.deskscan.DeskScan",
    "devicetree": "windows.devicetree.DeviceTree",
    "dlllist": "windows.dlllist.DllList",
    "driverirp": "windows.driverirp.DriverIrp",
    "drivermodule": "windows.malware.drivermodule.DriverModule",
    "driverscan": "windows.driverscan.DriverScan",
    "envars": "windows.envars.Envars",
    "filescan": "windows.filescan.FileScan",
    "getservicesids": "windows.getservicesids.GetServiceSIDs",
    "getsids": "windows.getsids.GetSIDs",
    "handles": "windows.handles.Handles",
    "iat": "windows.iat.IAT",
    "joblinks": "windows.joblinks.JobLinks",
    "ldrmodules": "windows.malware.ldrmodules.LdrModules",
    "mbrscan": "windows.mbrscan.MBRScan",
    "modscan": "windows.modscan.ModScan",
    "modules": "windows.modules.Modules",
    "mutantscan": "windows.mutantscan.MutantScan",
    "netstat": "windows.netstat.NetStat",
    "poolscanner": "windows.poolscanner.PoolScanner",
    "privileges": "windows.privileges.Privs",
    "registry.amcache": "windows.registry.amcache.Amcache",
    "registry.certificates": "windows.registry.certificates.Certificates",
    "registry.getcellroutine": "windows.registry.getcellroutine.GetCellRoutine",
    "registry.printkey": "windows.registry.printkey.PrintKey",
    "shimcache": "windows.shimcachemem.ShimcacheMem",
    "skeleton_key": "windows.malware.skeleton_key_check.Skeleton_Key_Check",
    "ssdt": "windows.ssdt.SSDT",
    "statistics": "windows.statistics.Statistics",
    "svclist": "windows.svclist.SvcList",
    "svcscan": "windows.svcscan.SvcScan",
    "symlinkscan": "windows.symlinkscan.SymlinkScan",
    "thrdscan": "windows.thrdscan.ThrdScan",
    "threads": "windows.threads.Threads",
    "timers": "windows.timers.Timers",
    "vadinfo": "windows.vadinfo.VadInfo",
    "vadwalk": "windows.vadwalk.VadWalk",
    "verinfo": "windows.verinfo.VerInfo",
    "virtmap": "windows.virtmap.VirtMap",
    "windows.windows": "windows.windows.Windows",
}


def plugin_plan(detectors, *, profile=None, include=None, exclude=None, config=None, strict=False):
    """Resolve and validate plugin selection before starting a case run."""
    if profile not in (None, "full", "triage"):
        raise ValueError(f"Unknown profile: {profile}")
    if config is not None:
        data = json.loads(config.read_text(encoding="utf-8-sig"))
        if not isinstance(data, dict) or set(data) not in ({"plugins"}, {"exclude_plugins"}):
            raise ValueError("Config must contain exactly one key: plugins or exclude_plugins")
        values = next(iter(data.values()))
        if not isinstance(values, list) or not values or not all(isinstance(v, str) for v in values):
            raise ValueError("Expected a non-empty list of plugin names")
        include = data.get("plugins")
        exclude = data.get("exclude_plugins")

    def names(values):
        aliases = {full: key for key, full in PLUGINS.items()}
        aliases.update({"amcache": "registry.amcache", "windows.amcache.Amcache": "registry.amcache"})
        result = []
        for value in values:
            key = aliases.get(value.strip(), value.strip())
            if key not in PLUGINS:
                raise ValueError(f"Unknown plugin {key!r}. See memdfir list.")
            if key not in result:
                result.append(key)
        return result

    if include is not None:
        if profile:
            raise ValueError("Choose either an exact plugin list or a profile")
        selected = names(include)
    else:
        selected = list(dict.fromkeys(["info", *(p for d in detectors for p in d.raw_inputs)]))
        if profile == "full" or (profile is None and not strict):
            selected = list(PLUGINS)
        elif profile == "triage":
            selected = list(TRIAGE_PLUGINS)
        excluded = names(exclude or [])
        selected = [key for key in selected if key not in excluded]
    if not selected:
        raise ValueError("No plugins selected")
    if strict:
        for detector in detectors:
            missing = sorted(set(detector.raw_inputs) - set(selected))
            if missing:
                raise ValueError(f"{detector.name} requires missing plugins: {', '.join(missing)}")
    return selected


def command(executable):
    if executable:
        if not executable.is_file():
            raise ValueError(problem("Volatility executable not found.",
                                     "Check --vol-path. Point it at vol, vol.exe or vol.py."))
        if executable.suffix.lower() == ".py":
            return [sys.executable, str(executable.resolve(strict=True))]
        return [str(executable.resolve(strict=True))]
    # A virtual environment can be used without activating it.
    binary = "vol.exe" if os.name == "nt" else "vol"
    local = Path(sys.executable).with_name(binary)
    if local.is_file():
        return [str(local)]
    found = shutil.which(binary)
    if not found:
        raise ValueError("Volatility 3 missing. Install memdfir[image] or pass --vol-path.")
    return [found]


def extract(image, destination, required, *, executable=None, offline=False, timeout=1800, jobs=1,
            case="-", live=True, color=True, counts=None):
    from analyzer.core.runs import collection_profile
    from analyzer.progress import ExtractionProgress
    if not image.is_file():
        raise ValueError(problem(f"Memory image not found or not a file: {image}",
                                 "Check --image. In Docker Compose use /evidence/<filename>."))
    image = image.resolve(strict=True)
    if not image.is_file() or not image.stat().st_size:
        raise ValueError(problem("The memory image is empty.", "Verify the capture size and use the original image with --image."))
    args = command(executable) + ["-q", "-f", str(image), "-r", "json"]
    if offline:
        args.append("--offline")
    destination.mkdir()
    print(f"Volatility exports: {destination}")

    progress = ExtractionProgress(case, image, collection_profile(required), jobs, len(required))
    with progress.display(live, color):
        if not progress.live:
            print("Selected plugins: " + ", ".join(required))
        return _collect(args, destination, required, timeout, jobs, progress, counts)


def _collect(args, destination, required, timeout, jobs, progress, counts):
    failures = {}

    def run_plugin(i, key):
        plugin = PLUGINS[key]
        target = destination / f"image.vmem_{key}.json"
        tmp = target.with_suffix(".partial")
        log = target.with_suffix(".stderr.txt")
        progress.start(i, key, plugin)
        try:
            with tmp.open("wb") as out, log.open("wb") as err:
                proc = subprocess.run(
                    [*args, plugin], stdout=out, stderr=err, stdin=subprocess.DEVNULL,
                    timeout=timeout, env={**os.environ, "PYTHONIOENCODING": "utf-8"},
                )
            if proc.returncode:
                raise ValueError(f"exit code {proc.returncode}")
            with tmp.open(encoding="utf-8-sig") as stream:
                rows = json.load(stream)
            if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
                raise ValueError("expected a JSON array of records")
            if key == "info" and not rows:
                raise ValueError("no Windows kernel information returned")
            count = len(rows)
            del rows
            tmp.replace(target)
            if counts is not None:
                counts[key] = count
            progress.finish(key, count)
        except (ValueError, OSError, subprocess.TimeoutExpired) as exc:
            issue = plugin_issue(exc, log, timeout, "--offline" in args)
            message = f"{plugin}: {issue}\n  Log: {log}"
            fatal = key in TRIAGE_PLUGINS or i == 1
            progress.finish(key, error=message, fatal=fatal)
            if fatal:
                raise ValueError(message) from exc
            failures[key] = issue if isinstance(exc, subprocess.TimeoutExpired) else str(exc)

    # Warm the symbol cache before launching concurrent readers.
    run_plugin(1, required[0])
    remaining = list(enumerate(required[1:], 2))
    if jobs == 1 or len(remaining) < 2:
        for i, key in remaining:
            run_plugin(i, key)
        return failures
    with ThreadPoolExecutor(max_workers=jobs) as pool:
        futures = [pool.submit(run_plugin, i, key) for i, key in remaining]
        try:
            for future in futures:
                future.result()
        finally:
            for future in futures:
                future.cancel()
    return failures
