# Detection Rules

Three detection rules covering endpoint, file and network telemetry. Each one is tested against harmless samples that should and should not alert.

| Rule | Format | Detects | ATT&CK |
|---|---|---|---|
| [Encoded PowerShell](sigma/proc_creation_win_powershell_encoded_susp.yml) | Sigma | Base64 PowerShell with a second suspicious sign | T1059.001, T1027.010 |
| [Auto-run macro launcher](yara/susp_office_macro_autoexec.yar) | YARA | Macros that auto-run, launch code and download or hide content | T1566.001, T1204.002, T1059.005 |
| [DNS tunneling](suricata/dns_tunneling.rules) | Suricata | Repeated DNS queries with long encoded labels | T1071.004 |

## Run the tests

On Ubuntu or WSL:

```bash
sudo apt update && sudo apt install -y suricata python3-venv
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python3 tests/validate.py
```

The script generates its own logs, text samples and packet captures in `tests/output/`. The samples contain no working malicious code. Tested with Suricata 7.0.3 and YARA 4.5.4. The Sigma rule is tested by converting it to SQL and querying sample events.

## 1. Encoded PowerShell (Sigma)

**Objective:** Attackers use `-EncodedCommand` to hide what PowerShell runs. Administrators use it too, so this rule also requires a stealth flag, an encoded download or execution keyword, or an unusual parent process such as Word.

**Log source:** Sysmon Event ID 1, or Security Event ID 4688 with command-line logging enabled.

**Triggers on:**

```text
powershell.exe -NoP -W Hidden -enc RwBlAHQALQBEAGEAdABlADsAIABHAGUAdAAtAFMAZQByAHYAaQBjAGUA
```

This decodes to `Get-Date; Get-Service`.

**False positives:** Intune, SCCM, Ansible and administrator scripts.

**Tuning:** Exclude an exact parent path, never PowerShell itself:

```yaml
    filter_intune:
        ParentImage: 'C:\Program Files (x86)\Microsoft Intune Management Extension\Microsoft.Management.Services.IntuneWindowsAgent.exe'
    condition: all of selection_* and 1 of indicator_* and not 1 of filter_*
```

**Limitations:** Misses PowerShell run without `powershell.exe` or `pwsh.exe`, and encoded commands with no second indicator.

## 2. Auto-run macro launcher (YARA)

**Objective:** Phishing documents often use a macro that runs on open, starts another program, and downloads or decodes a payload. The rule requires all three behaviors.

**Triggers on** a text file containing these inert VBA comments:

```vb
Attribute VB_Name = "ThisDocument"
' AutoOpen
' WScript.Shell
' MSXML2.XMLHTTP
```

**False positives:** Finance or reporting macros that call web APIs, and security training documents.

**Tuning:** Allowlist a reviewed file by hash. Add `import "hash"` at the top of the file and this line to the condition:

```yara
and hash.sha256(0, filesize) != "<sha256 of the approved file, lowercase>"
```

**Limitations:** Macros are compressed inside Office files, so scanning a `.docm` or `.xlsm` directly will not match. Extract the source first with `olevba -c file.docm > macro.txt`, then scan `macro.txt`. Older `.doc` and `.xls` files can be scanned directly, but compression may still hide some strings.

## 3. DNS tunneling (Suricata)

**Objective:** Tunneling tools such as iodine and dnscat2 carry data inside DNS queries, producing long random-looking labels. The rule alerts when one host sends 20 queries with a 45 to 63 character label within 60 seconds.

**Triggers on** 20 or more queries like this from one host within 60 seconds:

```text
<60 random hex characters>.t.example.com
```

**False positives:** Antivirus reputation lookups, DNS blocklists and some CDN or telemetry services. The 45-character minimum already avoids MD5 (32) and SHA-1 (40) labels.

**Tuning:** Exclude a verified domain by adding this directly after the `pcre` option:

```text
content:!".trusted-vendor.com"; endswith;
```

If alerts are still noisy, raise `count 20` to `count 50`. For slower tunnels, test `count 20, seconds 600`.

**Limitations:** Misses slow tunnels, short labels and encrypted DNS (DoH or DoT). If clients use an internal resolver, place the sensor between the clients and the resolver, or every alert will show the resolver's address.
