[Home](../README.md) / [First investigation](first-case.md) / Plugin catalog

# Volatility 3 collection profiles

**Full** runs all 56 entries in this catalog, including the 11 marked **Triage**. This list is scoped to the Windows artifacts supported by memdfir. It does not invoke every command shipped with Volatility. Both profiles run the same six detectors.

Use `memdfir list` to see plugin names. Each short name maps to `image.vmem_<name>.json`. You can use either column with `--plugins`. For example, `windows.windows.Windows` avoids ambiguous matching against WindowStations.

The full profile runs Amcache once. The legacy selectors `amcache` and `windows.amcache.Amcache` both resolve to `registry.amcache`, including in exclusion lists. New runs write only `image.vmem_registry.amcache.json`. Use `plugin registry.amcache` and the `registry-amcache-raw` index suffix for new runs. Previous runs keep their original files and replay behavior. The full profile also checks registry hives for hooked GetCellRoutine handlers.

When a required triage plugin or the first selected plugin fails, memdfir stops before ingestion. Other failed plugins are reported as warnings. Review `extraction.json` in the run folder for the selection and failures, even after a successful exit. Failed exports never enter the raw indices. A valid empty array contains no records to index.

| Export name | Volatility class | Profile |
| --- | --- | --- |
| `info` | `windows.info.Info` | Triage + Full |
| `netscan` | `windows.netscan.NetScan` | Triage + Full |
| `malfind` | `windows.malware.malfind.Malfind` | Triage + Full |
| `pslist` | `windows.pslist.PsList` | Triage + Full |
| `psscan` | `windows.psscan.PsScan` | Triage + Full |
| `psxview` | `windows.malware.psxview.PsXView` | Triage + Full |
| `pstree` | `windows.pstree.PsTree` | Triage + Full |
| `registry.hivelist` | `windows.registry.hivelist.HiveList` | Triage + Full |
| `registry.hivescan` | `windows.registry.hivescan.HiveScan` | Triage + Full |
| `registry.userassist` | `windows.registry.userassist.UserAssist` | Triage + Full |
| `scheduled_tasks` | `windows.registry.scheduled_tasks.ScheduledTasks` | Triage + Full |
| `bigpools` | `windows.bigpools.BigPools` | Full |
| `callbacks` | `windows.callbacks.Callbacks` | Full |
| `cmdline` | `windows.cmdline.CmdLine` | Full |
| `cmdscan` | `windows.cmdscan.CmdScan` | Full |
| `consoles` | `windows.consoles.Consoles` | Full |
| `deskscan` | `windows.deskscan.DeskScan` | Full |
| `devicetree` | `windows.devicetree.DeviceTree` | Full |
| `dlllist` | `windows.dlllist.DllList` | Full |
| `driverirp` | `windows.driverirp.DriverIrp` | Full |
| `drivermodule` | `windows.malware.drivermodule.DriverModule` | Full |
| `driverscan` | `windows.driverscan.DriverScan` | Full |
| `envars` | `windows.envars.Envars` | Full |
| `filescan` | `windows.filescan.FileScan` | Full |
| `getservicesids` | `windows.getservicesids.GetServiceSIDs` | Full |
| `getsids` | `windows.getsids.GetSIDs` | Full |
| `handles` | `windows.handles.Handles` | Full |
| `iat` | `windows.iat.IAT` | Full |
| `joblinks` | `windows.joblinks.JobLinks` | Full |
| `ldrmodules` | `windows.malware.ldrmodules.LdrModules` | Full |
| `mbrscan` | `windows.mbrscan.MBRScan` | Full |
| `modscan` | `windows.modscan.ModScan` | Full |
| `modules` | `windows.modules.Modules` | Full |
| `mutantscan` | `windows.mutantscan.MutantScan` | Full |
| `netstat` | `windows.netstat.NetStat` | Full |
| `poolscanner` | `windows.poolscanner.PoolScanner` | Full |
| `privileges` | `windows.privileges.Privs` | Full |
| `registry.amcache` | `windows.registry.amcache.Amcache` | Full |
| `registry.certificates` | `windows.registry.certificates.Certificates` | Full |
| `registry.getcellroutine` | `windows.registry.getcellroutine.GetCellRoutine` | Full |
| `registry.printkey` | `windows.registry.printkey.PrintKey` | Full |
| `shimcache` | `windows.shimcachemem.ShimcacheMem` | Full |
| `skeleton_key` | `windows.malware.skeleton_key_check.Skeleton_Key_Check` | Full |
| `ssdt` | `windows.ssdt.SSDT` | Full |
| `statistics` | `windows.statistics.Statistics` | Full |
| `svclist` | `windows.svclist.SvcList` | Full |
| `svcscan` | `windows.svcscan.SvcScan` | Full |
| `symlinkscan` | `windows.symlinkscan.SymlinkScan` | Full |
| `thrdscan` | `windows.thrdscan.ThrdScan` | Full |
| `threads` | `windows.threads.Threads` | Full |
| `timers` | `windows.timers.Timers` | Full |
| `vadinfo` | `windows.vadinfo.VadInfo` | Full |
| `vadwalk` | `windows.vadwalk.VadWalk` | Full |
| `verinfo` | `windows.verinfo.VerInfo` | Full |
| `virtmap` | `windows.virtmap.VirtMap` | Full |
| `windows.windows` | `windows.windows.Windows` | Full |
