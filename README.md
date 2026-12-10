<img alt="IIS December 2026, OrnisLab case files" src="assets/banner.svg" width="100%">

# IIS, December 2026: OrnisLab case files

On 8 December 2026, Microsoft fixed two flaws that both end with an attacker running code inside an IIS worker process. **NemesIIS** needs one HTTP request and was mass-exploited within a day. **IIS2Bleed** leaks server memory and turns stolen keys into code execution under specific conditions. This repository is OrnisLab's analysis of both: what broke, how it was found, what attackers did, what responders found on compromised servers, and what defenders should do.

> [!IMPORTANT]
> The two flaws are fixed by **two different updates**. NemesIIS needs the **.NET Framework** update; IIS2Bleed needs the **Windows cumulative update** (HTTP.sys). Installing one does not fix the other. After both are in place, **rotate ASP.NET machine keys**: a key stolen before patching keeps working afterwards.

## Name map

| Nickname | CVE | Where the bug is | Severity | Exploited | Case file |
| :-- | :-- | :-- | :-- | :-- | :-- |
| **NemesIIS** | CVE-2026-142748 | Classic ASP.NET page compilation (.NET Framework) | CVSS 9.8 | Yes; CISA KEV on 9 December 2026 | [nemesiis](nemesiis/README.md) |
| **IIS2Bleed** | CVE-2026-145705 | HTTP.sys range replies over HTTP/2 and HTTP/3 (Windows) | CVSS 7.5 (Microsoft); 9.8 for the full chain (researchers) | Not confirmed; not in KEV | [iis2bleed](iis2bleed/README.md) |

## How the two flaws meet

```mermaid
flowchart TD
  subgraph N[NemesIIS]
    N1[One crafted request] --> N2[Injected VB.NET compiled by ASP.NET]
  end
  subgraph B[IIS2Bleed]
    B1[HTTP/2 or HTTP/3 range request] --> B2[web.config over-read]
    B2 --> B4[Forged ViewState with leaked key]
  end
  N2 --> X["Code runs as the<br/>IIS app pool identity"]:::bad
  B4 --> X
  X --> K[machineKey theft]
  K -. survives patching .-> F[Future forged ViewState and logins]:::bad
  classDef bad fill:#fde4e3,stroke:#cf222e,color:#0b1f4d
```

The flaws are independent, and no public report shows them chained. They converge on the same asset: the ASP.NET **machine key**. IIS2Bleed can leak it directly. NemesIIS attackers have been seen stealing it after gaining execution. Either way, a stolen key lets an attacker forge ViewState and authentication tickets long after the original bug is patched.

## Timeline

```mermaid
timeline
  title IIS, December 2026
  21 Nov : IIS2Bleed reported to Microsoft
  2 Dec : NemesIIS reported to Microsoft
  8 Dec : Patch Tuesday fixes both : IIS2Bleed research published : First NemesIIS scanner traffic late in the day
  9 Dec : NemesIIS exploit public : Mass exploitation : CISA KEV
  10 Dec : 3,000+ NemesIIS compromises tracked by Huntress : Web shells, miners, RATs
```

## What the two have in common

**IIS is not one component.** A single IIS server runs code from at least three update channels: the Windows kernel driver (HTTP.sys), the .NET Framework (System.Web) and the application itself, with Exchange and SharePoint bringing their own. December 2026 put a critical bug in two of those channels at once. Teams that track "is IIS patched?" as one question got the wrong answer.

**Secrets at rest were the real prize.** Both stories end at `web.config` and the machine key. A patched server with a stolen key is still exposed, so remediation has three steps: patch, hunt, then rotate secrets.

**The disclosure-to-exploitation gap is now about a day.** NemesIIS was patched on a Monday, scanned that night and mass-exploited by Tuesday morning. Monthly patch windows no longer fit internet-facing IIS.

## Page outline

Each case file covers: a summary table, the root cause, discovery and disclosure, exploitation, forensic findings, detection, remediation, and an **OrnisLab assessment** with our own conclusions for defenders.

## Disclaimer

These files reflect public reporting and OrnisLab's analysis as of **10 December 2026**, two days after disclosure; expect updates. Findings attributed to a named organization are that organization's; where reports disagree, we say so. Indicators of compromise are defanged and may belong to shared or reassigned infrastructure, so validate before blocking. The files contain no exploit code, and nothing here may be used against systems you are not authorized to test.

## License

The case files, text and images in this repository are licensed under [CC BY 4.0](LICENSE).

---

<div align="center">

<a href="https://github.com/OrnisLab"><img src="https://raw.githubusercontent.com/OrnisLab/.github/main/profile/assets/avatar-light.png" alt="OrnisLab" width="56"></a>

**[OrnisLab](https://github.com/OrnisLab)**: Open Research Network for Intelligent Security

IIS, December 2026: NemesIIS (CVE-2026-142748) and IIS2Bleed (CVE-2026-145705)<br>
OrnisLab case files, last reviewed on 10 December 2026

For more detail on the Ornis cybersecurity platforms, visit **[ornis.com.tr](https://ornis.com.tr)**

<a href="https://github.com/OrnisLab/.github/blob/main/SECURITY.md">Security policy</a> &nbsp;|&nbsp; <a href="https://github.com/OrnisLab/.github/blob/main/CONTRIBUTING.md">Contribute</a> &nbsp;|&nbsp; <a href="https://www.isnet.net.tr">isnet.net.tr</a>

<sub>OrnisLab is maintained by İşNet (İş Net Elektronik Bilgi Üretim Dağıtım Ticaret ve İletişim Hizmetleri A.Ş.), headquartered in İstanbul, Türkiye. Each project is released under the license in its own repository.</sub>

</div>
