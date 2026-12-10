<img alt="IIS2Bleed (CVE-2026-145705), OrnisLab case file" src="assets/banner.svg" width="100%">

# IIS2Bleed (CVE-2026-145705)

A miscounted byte range in HTTP.sys, the Windows kernel driver behind IIS, lets an unauthenticated HTTP/2 or HTTP/3 request read past the end of a cached file. Microsoft scored it as a 7.5 information leak. The researchers showed that the leaked data can include `web.config` and its machine key, and turned that into code execution in 39 requests.

## At a glance

| Field | Details |
| :-- | :-- |
| **CVE** | CVE-2026-145705 ("IIS2Bleed") |
| **Severity** | CVSS 7.5 (Microsoft, confidentiality only); 9.8 for the full chain (researchers); CWE-125 out-of-bounds read |
| **Component** | HTTP.sys, on all Windows builds the researchers tested, including Server 2022, Server 2025 and Windows 11 |
| **Protocols** | HTTP/2 and HTTP/3 only; HTTP/1.1 is not affected. HTTP/2 is on by default for HTTPS sites on IIS 10 |
| **Fixed** | Windows cumulative updates of 8 December 2026 (KBs below) |
| **Credit** | Reported by Pietro Foroni (HWG Sababa) on 21 November 2026; chain weaponized with Equixly. Microsoft closed the report as a duplicate and credits six researchers |
| **Exploited** | Microsoft: not exploited, "Exploitation Less Likely". Not in CISA KEV. One unconfirmed report (below) |

## Root cause

When a client asks for several byte ranges of a file, the server answers with a multipart reply. On the HTTP/2 and HTTP/3 path, HTTP.sys drops any range it cannot satisfy but still builds the reply using the **original** range count. The extra part reads beyond the end of the cached file. The HTTP/1.1 path uses a sibling function that corrects the count first, which is why HTTP/1.1 is safe.

```mermaid
sequenceDiagram
  autonumber
  participant A as Client (HTTP/2 or HTTP/3)
  participant H as HTTP.sys
  participant C as IIS file cache
  A->>H: GET static file, several byte ranges, one invalid
  H->>H: Drop invalid range, keep old count
  H->>C: Read parts using the stale count
  C-->>H: File bytes plus adjacent cache memory
  H-->>A: 206 Partial Content with leaked data
```

What sits next to the file in the cache decides what leaks. In the researchers' tests that included cached static files up to 256 KB, connection strings (a SQL password in one test) and, under the right conditions, the whole `web.config`. Small over-reads into unmapped memory can instead crash Windows with bugcheck 0x3B; a second crash path (0x12E) was found by code review but not demonstrated.

## From leak to code execution

The leak becomes code execution only when several conditions line up:

```mermaid
flowchart LR
  Q1([HTTP/2 or HTTP/3 on?]) -->|no| SAFE[Not affected]:::ok
  Q1 -->|yes| L[Over-read and possible crash]:::warn
  L --> Q2([web.config reachable?<br/>8.3 name, not all requests managed])
  Q2 -->|no| L2[Other cached files leak]:::warn
  Q2 -->|yes| W[Connection strings and passwords leak]:::bad
  W --> Q3([Explicit machineKey?])
  Q3 -->|no| W2[Secrets only, no ViewState forgery]:::bad
  Q3 -->|yes| R[Code runs as the app pool identity]:::bad
  classDef ok fill:#d8f3e3,stroke:#2e9e6b,color:#0b1f4d
  classDef warn fill:#fff1cc,stroke:#b5700a,color:#0b1f4d
  classDef bad fill:#fde4e3,stroke:#cf222e,color:#0b1f4d
```

- **8.3 short names** are created by default on the Windows system volume, which is how the attacker can address `web.config` in a way that bypasses the request filter that normally blocks it.
- **`runAllManagedModulesForAllRequests="true"`** routes every request through ASP.NET and blocks the `web.config` route. Umbraco 8.18.15, which does this, leaked other cached files but not `web.config`.
- **Explicit machine keys** are common in web farms and CMS deployments. Auto-generated keys (the framework default) are stored elsewhere and did not leak this way.

**Lab result.** Against DNN 10.4.1, the researchers recovered the key in 36 requests and ran commands in 39, in about one second, as `iis apppool\dnn` (not SYSTEM).

## Discovery and disclosure

| Date (2026) | Event |
| :-- | :-- |
| 21 Nov | Pietro Foroni (HWG Sababa) reports the flaw to Microsoft |
| Before 8 Dec | Microsoft closes the report as a duplicate; others had found the same bug independently |
| 8 Dec | Fix in December Patch Tuesday; HWG Sababa and Equixly publish the technical description and a lab recording, but hold back their exploit |
| 9–10 Dec | An independent GitHub reproduction appears; it leaks `web.config` and verifies recovered keys offline, but stops before building a payload |
| 10 Dec | Still listed as not exploited; not in KEV |

## Exploitation and forensic notes

**One unconfirmed report.** The managed detection provider Blumira reported code execution through IIS worker processes on two customer servers within a day of disclosure and linked it to the IIS2Bleed chain. Responders saw an automated `whoami` check on one host and tool staging on another, but **could not confirm that a leaked key was used**.

**Our reading of that report.** The artifacts Blumira listed, `C:\ProgramData\b.bat`, a renamed PowerShell at `C:\Users\Public\pwsh.exe` and the payload host 180.71.194[.]241, also appear in Huntress's and Arctic Wolf's NemesIIS reports from the same days. The most likely explanation is NemesIIS exploitation on servers that also happened to be exposed to IIS2Bleed. Until there is evidence of forged ViewState, we treat IIS2Bleed as **not yet confirmed exploited in the wild**.

**What an IIS2Bleed attack would leave behind:**

| Evidence | Where | Strength |
| :-- | :-- | :-- |
| 404 for an 8.3 name such as `WEB~1.CON`, then 206 responses from the same client and site | IIS logs | Strongest log lead; 404s alone are not proof |
| Substatus codes 404.7, 404.3 or 404.5 | IIS logs | Probing for config or backup files |
| A multipart 206 reply whose extra part ends before it starts | TLS-terminating proxy captures | Strongest wire evidence; captures may contain the leaked secrets |
| Bugcheck 0x3B or 0x12E involving HTTP.sys | Windows crash dumps | Possible failed attempt; a crash alone does not prove a leak |
| `w3wp.exe` spawning shells, new files in the web root | EDR, file integrity | Post-exploitation, shared with NemesIIS |

Do not probe production servers with malformed ranges to test for the bug; the same request that leaks memory can crash the host.

## Detection

1. Inventory every Windows host that serves HTTPS through HTTP.sys, not just IIS: other Windows services built on HTTP.sys share the driver.
2. Check whether HTTP/2 or HTTP/3 is enabled on those hosts and whether they sit behind a proxy that speaks HTTP/1.1 to them.
3. For classic ASP.NET sites, check `web.config` for an explicit `machineKey` and for `runAllManagedModulesForAllRequests`.
4. Run the log hunt in the table above for the period from 8 December onwards.

## Remediation

1. **Install the Windows cumulative update and restart.** Non-hotpatch updates take effect only after a reboot.

| Windows release | Update |
| :-- | :-- |
| Windows Server 2025 | KB5134635 (hotpatch KB5134633) |
| Windows Server 2022 | KB5133464 |
| Windows Server 2019 / Windows 10 1809 | KB5134640 |
| Windows 11 24H2, 25H2, 26H2 | KB5135566 (hotpatch KB5135659) |
| Windows 11 26H1 | KB5135564 |
| Windows 10 21H2 / 22H2 | KB5134642 |

2. **Then rotate secrets, in this order.** Rotating a key on an unpatched server only gives the attacker a new key to read. After patching, regenerate the `machineKey` across the farm and change connection-string passwords. Users will need to sign in again, ViewState and forms tickets protected by the old key stop validating, and data encrypted with the old key may become unreadable, so plan the change.
3. **If you cannot patch yet:**
   - Disable HTTP/2 and HTTP/3 machine-wide by setting `EnableHttp2Tls`, `EnableHttp2Cleartext` and `EnableHttp3` to 0 under `HKLM\SYSTEM\CurrentControlSet\Services\HTTP\Parameters`, then reboot. Record the old values; gRPC and other HTTP/2 clients will break. This is the only interim step that stops the over-read.
   - Or disable HTTP/2 per HTTPS binding (Server 2019+) and QUIC (Server 2022+).
   - Or put IIS behind a reverse proxy, CDN or load balancer that speaks HTTP/1.1 to the origin, and block direct access.
   - Blocking `~` in URLs or stripping 8.3 names closes only the `web.config` route; the over-read and the crash remain.

## OrnisLab assessment

**Base scores do not describe chains.** Microsoft's 7.5 is correct for what HTTP.sys does: it leaks memory. What the leak exposes depends on the application stack above it, and in a common configuration the result is code execution. Prioritization based only on CVSS would have put IIS2Bleed in the normal monthly cycle. We recommend scoring by what the leak can reach in your environment: any IIS host with an explicit `machineKey` and HTTP/2 enabled should be treated as critical.

**"Duplicate" is a warning sign.** Microsoft closed the report as a duplicate and credited six researchers. Several independent teams finding the same kernel bug at the same time, in an era of AI-assisted code review, means attackers can find it too. Exploitation status should be watched closely in the coming weeks even though none is confirmed today.

**Keys in config files are the weak point.** IIS2Bleed only reaches code execution because a long-lived secret sits in a file the web server caches. Moving machine keys and connection strings out of `web.config` (protected configuration, a secrets store, or auto-generated keys where a farm is not needed) removes the payoff of this and any future file-disclosure bug.

**Attribution should wait for evidence.** The one public report of IIS2Bleed exploitation shares its indicators with NemesIIS campaigns. Two IIS bugs disclosed on the same day will be confused often; investigators should name the bug only when they can show the mechanism, such as 8.3-name probes followed by partial-content replies for IIS2Bleed, or WinSxS reads followed by compilation for NemesIIS.

---

<div align="center">

<a href="https://github.com/OrnisLab"><img src="https://raw.githubusercontent.com/OrnisLab/.github/main/profile/assets/avatar-light.png" alt="OrnisLab" width="56"></a>

**[OrnisLab](https://github.com/OrnisLab)**: Open Research Network for Intelligent Security

IIS2Bleed (CVE-2026-145705), HTTP.sys memory leak that can lead to code execution on IIS<br>
OrnisLab case file, last reviewed on 10 December 2026

For more detail on the Ornis cybersecurity platforms, visit **[ornis.com.tr](https://ornis.com.tr)**

<a href="https://github.com/OrnisLab/iis-advisories">All case files</a> &nbsp;|&nbsp; <a href="https://github.com/OrnisLab/.github/blob/main/SECURITY.md">Security policy</a> &nbsp;|&nbsp; <a href="https://github.com/OrnisLab/.github/blob/main/CONTRIBUTING.md">Contribute</a> &nbsp;|&nbsp; <a href="https://www.isnet.net.tr">isnet.net.tr</a>

<sub>OrnisLab is maintained by İşNet (İş Net Elektronik Bilgi Üretim Dağıtım Ticaret ve İletişim Hizmetleri A.Ş.), headquartered in İstanbul, Türkiye. Each project is released under the license in its own repository.</sub>

</div>
