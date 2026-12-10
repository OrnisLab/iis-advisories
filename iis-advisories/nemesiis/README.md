<img alt="NemesIIS (CVE-2026-142748), OrnisLab case file" src="assets/banner.svg" width="100%">

# NemesIIS (CVE-2026-142748)

One unauthenticated HTTP request to a default IIS server with classic ASP.NET could make the server compile and run attacker-supplied code. NemesIIS needed no memory corruption, no custom application and no login. It was patched on 8 December 2026 and exploited at scale the next morning.

## At a glance

| Field | Details |
| :-- | :-- |
| **CVE** | CVE-2026-142748 ("NemesIIS") |
| **Severity** | CVSS 3.1 9.8 (critical); CWE-94, code injection |
| **Vulnerable** | .NET Framework 3.5 and 4.6.2–4.8.1 on Windows Server 2016–2025 and supported Windows 10 and 11 releases |
| **Also exposed** | Exchange Server and SharePoint Server, which use the same compilation pipeline; any third-party classic ASP.NET application |
| **Not affected** | ASP.NET Core, .NET 5 and later, Azure App Service on Linux |
| **Unpatched gap** | Searchlight Cyber says Windows Server 2012 and 2012 R2 are vulnerable; Microsoft lists no update for them |
| **Fixed** | .NET Framework updates of 8 December 2026 (component builds below) |
| **Credit** | Searchlight Cyber (A. Kues), reported with OpenAI |
| **Exploited** | Yes; CISA KEV on 9 December 2026, federal deadline 12 December |

## Root cause

NemesIIS is a chain of three logic flaws, each harmless on its own:

```mermaid
flowchart LR
  A["1. Legacy path handling<br/>multi-dot segments become parent-directory steps;<br/>a long-path fallback skips the traversal check"] --> B["2. Cookieless session filter<br/>keeps a stale pointer, moving query text<br/>into the path after HTTP.sys validated it"]
  B --> C["3. VB.NET page compilation<br/>file name written into generated code unescaped;<br/>Unicode quotes break out of the string"]
  C --> D["Attacker statements run in a<br/>shared constructor before the request fails"]:::bad
  classDef bad fill:#fde4e3,stroke:#cf222e,color:#0b1f4d
```

**Reaching a page outside the web root.** With legacy path handling on (the default for applications that target .NET Framework versions before 4.6.2), unusual dot sequences in a path are normalized into parent-directory steps. An anti-traversal check has a length-based fallback that misses this for long paths.

**Smuggling text past validation.** The native filter that handles cookieless session tokens rewrites the URL but keeps a stale pointer to the query string. Part of the query ends up in the path after HTTP.sys has already validated the original request.

**Turning a file name into code.** ASP.NET's banned-character check runs on a normalized path, and the VB.NET code generator writes the file name into a compiler directive without escaping it. VB.NET treats certain Unicode quote and line-separator characters as string delimiters, and Windows allows them in file names, so the "file name" can close the string and add statements.

**The target was already on disk.** A default `.aspx` file inside the Windows component store (WinSxS) has no language declaration, so it compiles as VB.NET. Code placed in its shared constructor runs before the request fails. That is why a clean, default IIS installation was enough.

## Discovery and disclosure

Searchlight Cyber reported the flaw to Microsoft together with OpenAI on 2 December 2026. Microsoft shipped a fix six days later, an unusually short turnaround. Searchlight held back its full write-up because of how easy exploitation was, but working requests became public anyway within a day.

```mermaid
timeline
  title NemesIIS, first 48 hours (UTC)
  2 Dec : Reported to Microsoft
  8 Dec : Fix released : 23:22 first scanner attempts
  9 Dec : ~07:00 working exploit public : Mass exploitation begins : NCSC confirms exploitation : CISA KEV
  10 Dec : Web shells deployed : 3,000+ servers compromised (Huntress)
```

## Exploitation

| Observer | What they reported |
| :-- | :-- |
| Arctic Wolf | First attempts at 23:22 UTC on 8 December from commercial attack-surface scanners; broad activity from about 07:00 UTC on 9 December; 34,794 HTTP events across 124 payload families by publication |
| Palo Alto Networks Unit 42 | Exploitation attempts within hours of disclosure |
| Huntress | Activity from 9 December; 3,004 servers in about 2,724 organizations by 14:34 UTC on 10 December, growing at 20–40 hosts every 15 minutes |
| Field Effect | Attempts to deploy web shells on compromised servers by 10 December |
| Symantec | Three campaigns from 9 December: web shells under `w3wp.exe`, then PowerShell loaders, implants and Cobalt Strike beacons |

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#1c61ca"}}}}%%
xychart-beta
  title "NemesIIS compromises tracked by Huntress"
  x-axis ["9 Dec 16:37", "9 Dec 21:00", "10 Dec 02:30", "10 Dec 14:34"]
  y-axis "Servers" 0 --> 3200
  bar [532, 1579, 2261, 3004]
```

## Forensic findings

Huntress, Arctic Wolf and Symantec published enough detail to reconstruct how attackers used their access. Our summary of the activity, from most to least common:

```mermaid
flowchart TD
  E[One exploit request]:::bad --> V["Validation<br/>marker headers, whoami, math canary"]
  V --> D["Discovery<br/>ipconfig, tasklist, netstat, net user"]
  D --> S["Secret harvesting<br/>web.config search, cloud metadata, machineKey"]
  D --> M["Monetization<br/>Monero miners, rival-miner killing"]
  D --> P["Persistence<br/>ASPX web shells, scheduled tasks, startup scripts"]
  P --> H["Hands-on-keyboard (few hosts)<br/>reverse shells, Cobalt Strike, domain controller access"]:::bad
  classDef bad fill:#fde4e3,stroke:#cf222e,color:#0b1f4d
```

**The compile step leaves a trail.** Because the exploit works by getting ASP.NET to compile a page, every attempt leaves `w3wp.exe` launching `vbc.exe` (and often `cvtres.exe`), writing `.vb` source and producing an `App_Web_*.dll`. Huntress counted 182 compiler processes for 91 compiles on one host.

**HTTP status codes are misleading.** In one log Huntress reviewed, 128 exploit requests produced 66 HTTP 500 and 47 HTTP 200 responses. A 500 can still be a successful compile, and a 404 can mean the attacker guessed the wrong WinSxS folder on a vulnerable server.

**Payload shapes.** Huntress saw three: direct `whoami` or `hostname` under `w3wp.exe`; a two-request loader that writes output to `C:\Windows\TEMP\o_<6 chars>.txt` and reads it back; and a single-request check that echoes a `NEMESIIS-RCE` marker. Arctic Wolf saw variants that take commands from an `X-Cmd` header, a request parameter or the User-Agent, turning the bug into a reusable command channel.

**Machine keys were a target from day one.** Arctic Wolf saw payloads reading `machineKey` and `ValidationKey` values, including by reflection on the runtime's auto-generated keys. Huntress found an in-memory module (`m15.dll`, about 8 KB) that steals keys, including auto-generated ones. A stolen key enables ViewState forgery that survives patching.

**Persistence.** Small keyed ASPX web shells named `_vti_<6 hex>.aspx` in `aspnet_client`, `system_web`, `Config` and `App_Start`, some backdated by about 18 years; `ant.aspx` (AntSword-compatible), `resp1a2b3.aspx` and `nms_k7p.aspx`; scheduled tasks named `MicrosoftEdgeUpdateTask<4 hex>`; `%Startup%\MicrosoftEdgeUpdate.cmd`; an embedded Python 3.11.7 interpreter in `%TEMP%\EdgeComponentStaging\` whose backdoor fetches its C2 address from an Ethereum smart contract; and a reported backdoor account matching `svc_iis*`.

**Tooling.** GodPotato fetched with `certutil` for privilege escalation; Monero miners (`netsvc.exe`, `nm-helper.exe`) behind a Rust Stratum relay disguised as `svchost.exe`; a Nim agent (`FinalNimAgent.exe`, also seen as `iis2.exe`); NukeRAT; `Invoke-ConPtyShell`; and webhook.site and ntfy.sh used for exfiltration.

**Selected indicators (defanged).**

| Indicator | Role | Reported by |
| :-- | :-- | :-- |
| 149.104.111[.]71 | Payload delivery and beaconing | Huntress, Arctic Wolf |
| 180.71.194[.]241 (ports 4999, 5999) | Batch-script hosting | Huntress, Arctic Wolf |
| 134.255.225[.]217:8082 | `tesst.json`, `netsrv.exe` | Huntress, Arctic Wolf |
| 132.243.175[.]158:8008 | `FinalNimAgent.exe` | Huntress, Arctic Wolf |
| 129.226.91[.]205:8081 | Reverse shell on a domain controller | Huntress |
| 45.39.198[.]18, c05.45-39-198-18.sslip[.]io | `install.ps1` and its C2 | Huntress |
| kaquanhao.oss-cn-hongkong.aliyuncs[.]com | NukeRAT and executable hosting | Huntress, Arctic Wolf |
| td-pool-01.f1push-eino.workers[.]dev | Mining pool | Huntress, Arctic Wolf |
| 211.167.38[.]218, 211.167.38[.]226 | Exploit sources | Arctic Wolf |

File paths seen across reports: `C:\Windows\Temp\svchost.exe`, `C:\Windows\Temp\gp.exe`, `C:\ProgramData\b.bat`, `C:\ProgramData\netsvc\`, `C:\Users\Public\pwsh.exe`, `C:\Windows\TEMP\o_*.txt`. Huntress also published SHA-256 hashes and three YARA rules.

**Scope of harm.** Huntress assessed that most victims were only probed, with a minority seeing web shells, credential theft, miners or RATs, and a few hands-on-keyboard intrusions, including one where a domain controller was reached and the attacker checked endpoint rollback settings, a common ransomware precursor.

**ATT&CK techniques (OrnisLab mapping):** T1190, T1059.001, T1059.003, T1059.006, T1505.003, T1053.005, T1547.001, T1068, T1105, T1027, T1620, T1552.001, T1552.005, T1562.001, T1496, T1082, T1016, T1057, T1049, T1087.001, T1560.001, T1071.001, T1102.

## Detection

**Request layer (IIS, proxy or WAF logs).** Decode URLs repeatedly before matching, then look for:

1. Cookieless session tokens such as `(X(` or `(S(` in the path.
2. Repeated multi-dot segments (`/.../`) followed by `Windows/WinSxS` and `aspnet_webadmin` paths.
3. Percent-encoded typographic quotes (`%E2%80%9C`, `%E2%80%9D`) and line separators (`%E2%80%A8`).
4. Unusually long paths (about 250–300 characters) with padding, often with no User-Agent.
5. Headers such as `X-NemesIIS`, `X-Cmd`, `X-Marker`, `X-Proof` and markers `NEMESIIS-RCE` or `__NEM_`.

IIS records the decoded path in `cs-uri-stem`, so log-based hunts work even when traffic was encrypted.

**Host layer: Huntress's confidence model.**

| Signal | Confidence |
| :-- | :-- |
| `w3wp.exe` compiling pages (`vbc.exe`) | Low alone; normal ASP.NET does this |
| `w3wp.exe` reading the WinSxS `aspnet_webadmin` `default.aspx` (event 4663, needs a SACL) | High |
| Both within about 10 seconds | Critical |
| Plus a YARA match on preserved artifacts | Strongest |

**Post-exploitation.** `w3wp.exe` spawning `cmd.exe`, PowerShell, script hosts or LOLBins; `w3wp.exe` creating `.aspx`, `.ashx` or `.config` files; new local accounts, scheduled tasks or IIS modules since 8 December.

## Remediation

1. **Install the .NET Framework update, not just the Windows update.** Install the component package for each installed framework, then restart. Verify the build, because the "offering" KB may not show as installed:

| Framework | Fixed build |
| :-- | :-- |
| 3.5 | 2.0.50727.8990, .9077 or .9192, depending on release |
| 4.6.2–4.7.2 | 4.7.4152.0 |
| 4.8 | 4.8.4813.0 |
| 4.8.1 | 4.8.9366.0 |

2. **Patch what runs on top.** Exchange and SharePoint servers, third-party ASP.NET applications, and custom Windows container images (rebuild on a patched base image).
3. **If you cannot patch today:** apply Microsoft or vendor WAF rules (they cover known patterns only), put the server behind a VPN or pre-authentication proxy, restrict outbound connections from IIS, and consider setting `System.IO.UseLegacyPathHandling` to `false` after testing (a VulnCheck recommendation).
4. **Assume compromise if exposed since 8 December.** Preserve IIS logs and `o_*.txt` files, hunt for web shells, accounts, tasks and modules, rotate app pool and service credentials, and regenerate machine keys. Rebuild from a known-good backup if you find more than discovery commands.
5. **Windows Server 2012 / 2012 R2:** with no listed fix, isolate or retire internet-facing instances.

## OrnisLab assessment

**Three "low" bugs made one critical one.** None of the three flaws would be a headline alone: a path normalization quirk, a stale pointer in a legacy filter, and a missing escape in a code generator. Code reviews that grade bugs one at a time miss this class of chain. Legacy compatibility features, which nobody actively tests, are where such chains are most likely to hide.

**Default installations count as attack surface.** The exploit's target was a file Windows installs by default, inside a folder administrators never look at. Removing unused IIS features and ASP.NET versions from servers that do not need them would have reduced exposure before anyone knew about the bug.

**Patching closed the door but not the room.** Within a day, attackers were stealing machine keys, including auto-generated ones. For an IIS server exposed during 8–10 December, patching without key rotation and a hunt leaves a forged-ViewState backdoor in place. We recommend treating every exposed server from that window as an incident, not a patch ticket.

**Twenty-four hours is the new planning number.** Scanning began within hours of the fix, a working exploit was public by the next morning, and thousands of servers were compromised by the second day. Internet-facing IIS needs an emergency patch path that can complete within a day, and a compensating control (WAF rule, access restriction) ready for the hours before it does.

---

<div align="center">

<a href="https://github.com/OrnisLab"><img src="https://raw.githubusercontent.com/OrnisLab/.github/main/profile/assets/avatar-light.png" alt="OrnisLab" width="56"></a>

**[OrnisLab](https://github.com/OrnisLab)**: Open Research Network for Intelligent Security

NemesIIS (CVE-2026-142748), unauthenticated remote code execution in classic ASP.NET on IIS<br>
OrnisLab case file, last reviewed on 10 December 2026

For more detail on the Ornis cybersecurity platforms, visit **[ornis.com.tr](https://ornis.com.tr)**

<a href="https://github.com/OrnisLab/iis-advisories">All case files</a> &nbsp;|&nbsp; <a href="https://github.com/OrnisLab/.github/blob/main/SECURITY.md">Security policy</a> &nbsp;|&nbsp; <a href="https://github.com/OrnisLab/.github/blob/main/CONTRIBUTING.md">Contribute</a> &nbsp;|&nbsp; <a href="https://www.isnet.net.tr">isnet.net.tr</a>

<sub>OrnisLab is maintained by İşNet (İş Net Elektronik Bilgi Üretim Dağıtım Ticaret ve İletişim Hizmetleri A.Ş.), headquartered in İstanbul, Türkiye. Each project is released under the license in its own repository.</sub>

</div>
