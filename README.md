<div align="center">

# 🛰️ FORENSIC REPORT: HAVOC C2 IN A PACKET CAPTURE

### Decrypting a command and control session from `traffic.pcapng`

![type](https://img.shields.io/badge/type-network%20forensics-e63946?style=flat-square&labelColor=1b1b1b)
![c2](https://img.shields.io/badge/C2-Havoc%20Demon-e63946?style=flat-square&labelColor=1b1b1b)
![crypto](https://img.shields.io/badge/crypto-AES--256--CTR-e63946?style=flat-square&labelColor=1b1b1b)
![tool](https://img.shields.io/badge/tool-custom%20Python-e63946?style=flat-square&labelColor=1b1b1b)
![answers](https://img.shields.io/badge/answers-6%2F6-e63946?style=flat-square&labelColor=1b1b1b)

</div>

---

> Nothing is hidden in this report. Every answer, every flag and every credential found in the evidence is shown in full.

## 1. Case sheet

| | |
|---|---|
| **Category** | Network forensics, command and control (C2) traffic analysis |
| **Evidence** | `evidence.zip` containing one file, `traffic.pcapng` |
| **Evidence MD5 (zip)** | `a7d64354e4b8798cff6e063449c1e64f` (matches the published hash) |
| **Victim** | `10.0.2.38`, host `WIN-9H86M71MBE9`, user `paco`, domain `clientserver.thm` |
| **Attacker** | `10.0.2.37` |
| **Capture date** | 2023-11-15, 04:21:31 to 04:24:33 AM UTC (capture clock) |
| **C2 framework** | Havoc (agent called a *Demon*), default profile |
| **Weakness exploited by the analyst** | The agent sends its AES key and IV **in clear text** in the first packet |

## 2. Final answers

| # | Question | Answer |
|---|----------|--------|
| 1 | SID of the user the attacker executes everything under | `S-1-5-21-679395392-3966376528-1349639417-1103` |
| 2 | Link-local IPv6 address of the server | `fe80::e134:1b0c:c8d5:3020%6` |
| 3 | Flag the attacker printed | `THM{HavOc_C2_DeCRypTing_is_Fun_Fun_FUN}` |
| 4 | Persistence account, format `username:password` | `administrato:WfD3hz3AXZ4n` |
| 5 | Full path of the important file | `C:\Users\paco\Desktop\Files\clients.csv` |
| 6 | Flag inside that file | `THM{I_Can_SEE_ThE_fiL3_YoU_ToOk}` |

## 3. Contents

1. [Case sheet](#1-case-sheet) and [final answers](#2-final-answers)
2. [Attack in one picture](#4-attack-in-one-picture)
3. [Approach and tooling](#5-approach-and-tooling)
4. [Analysis steps 0 to 7](#6-analysis)
5. [Questions 1 to 6](#7-questions)
6. [Timeline](#8-timeline)
7. [Indicators of compromise](#9-indicators-of-compromise)
8. [MITRE ATT&CK mapping](#10-mitre-attck-mapping)
9. [Detection and remediation](#11-detection-and-remediation)
10. [Reproduce it yourself](#12-reproduce-it-yourself)
11. [Lessons learned](#13-lessons-learned)

## 4. Attack in one picture

```mermaid
sequenceDiagram
    participant V as Victim 10.0.2.38 (paco)
    participant A as Attacker 10.0.2.37
    V->>A: GET :1337/install.ps1 (PowerShell)
    A-->>V: one-line stager
    V->>A: GET :1337/notepad.exe (x2: Invoke-WebRequest, WebClient)
    A-->>V: 95,744 byte MZ file = Havoc Demon
    Note over V: Start-Process notepad.exe (fake)
    V->>A: POST :80 registration (magic deadbeef, key + IV in clear)
    loop check-ins
        A-->>V: task (ipconfig, systeminfo, echo flag, net user, dir, type)
        V->>A: POST :80 encrypted output
    end
```

The capture shows **four TCP conversations** between the victim and the attacker:

1. The victim downloads a PowerShell script named `install.ps1` from a Python web server on port 1337.
2. That script downloads `notepad.exe` from the same server and starts it. The file is **not** Notepad. It is a Havoc agent.
3. The Demon contacts the team server on port 80. The traffic is AES-256 in counter mode, but the agent sends the key and IV in clear text in its first packet. That mistake lets us decrypt the whole session.
4. The decrypted session shows the attacker running discovery commands, printing a flag, creating a local administrator, listing folders, and reading `clients.csv`, which holds a second flag.

## 5. Approach and tooling

Wireshark is enough for the first half, but the second half needs AES decryption. To keep every step repeatable, I wrote a small Python script that works from the raw file:

- parses the pcapng format directly;
- rebuilds the TCP streams and removes Ethernet padding bytes (using the IP total length);
- splits the HTTP messages on port 80;
- decrypts the Havoc traffic with the `cryptography` package.

The full script is [`scripts/mayhem_solve.py`](scripts/mayhem_solve.py). Every screenshot below is the real output of that script on the real evidence file, on a Kali Linux desktop. The yellow boxes in the screenshots mark the answers.

| Script step | What it does |
|-------------|--------------|
| `flows` | Lists every TCP stream with payload |
| `ps1`, `exe` | Prints the stager, carves the fake `notepad.exe` and hashes it |
| `init`, `keyiv`, `meta` | Parses the registration packet, extracts key and IV, decrypts the agent metadata |
| `tasks` | Decrypts every operator command |
| `whoami`, `ipconfig`, `flag`, `persist`, `files`, `csv` | Decrypts the agent output for each question |
| `timeline` | Prints the capture time of each key packet |

---

## 6. Analysis

### Step 0: verify the evidence

The published MD5 of the zip is `a7d64354e4b8798cff6e063449c1e64f`. It was checked before opening anything. The archive holds a single file, `traffic.pcapng`.

![Evidence hash and contents](images/01_evidence_hash_and_contents.png)

The hash matches, so the file is the intended one. The capture contains live malware traffic, so it is handled only on a lab machine.

### Step 1: map the conversations

```bash
python3 mayhem_solve.py traffic.pcapng flows
```

![TCP conversations](images/02_tcp_conversations.png)

| Stream | Meaning |
|--------|---------|
| `10.0.2.38:57344` to `10.0.2.37:1337` | First web request on port 1337 |
| `10.0.2.38:57345` to `10.0.2.37:1337` | Second web request on port 1337 |
| `10.0.2.38:57346` to `10.0.2.37:1337` | Third web request on port 1337 |
| `10.0.2.38:57347` to `10.0.2.37:80` | Long session on port 80, 04:21:35 to 04:24:33 AM UTC, 270 packets |

Port 1337 is a classic hacker port and port 80 is plain web traffic. The last stream is the longest and the most interesting.

> [!NOTE]
> These times come from the capture. The HTTP `Date` headers of the attacker's web server show 04:08 AM GMT, about thirteen minutes earlier. The two clocks belong to different machines, so the capture clock is used for the timeline.

### Step 2: the PowerShell stager on port 1337

```bash
python3 mayhem_solve.py traffic.pcapng ps1
```

The first stream is a request for `install.ps1`. The user agent contains `WindowsPowerShell/5.1`, so the victim fetched it with PowerShell. The server banner `SimpleHTTP/0.6 Python/3.11.6` shows the attacker used `python3 -m http.server 1337`.

![install.ps1 stager](images/03_install_ps1_stager.png)

The script is one line. In readable form it:

1. sets the download address to `http://10.0.2.37:1337/notepad.exe`;
2. sets the output path to `C:\Users\paco\Downloads\notepad.exe`;
3. downloads the file with `Invoke-WebRequest`;
4. downloads it a second time with `System.Net.WebClient`;
5. starts it with `Start-Process`.

The double download explains why the capture contains two separate requests for `notepad.exe`.

### Step 3: the fake `notepad.exe`

```bash
python3 mayhem_solve.py traffic.pcapng exe notepad_dropper.bin
```

The response of the third stream is rebuilt and the HTTP headers are cut off. The body starts with `MZ`, the signature of a Windows executable, and its length of 95,744 bytes equals the `Content-Length` header.

![notepad.exe carved from the capture](images/04_fake_notepad_exe.png)

The server's `Last-Modified` time is 01:34:02 AM GMT, long before the attack, so the file was prepared in advance. Real Notepad is never downloaded from a Python web server on an internal address. This file is the Havoc Demon.

| Hash | Value |
|------|-------|
| MD5 | `a13daa35fd7b873f87379a94b97168e2` |
| SHA-256 | `99784f28e4e95f044d97e402bbf58f369c7c37f49dc5bf48e6b2e706181db3b7` |

### Step 4: recognise the Havoc framework on port 80

```bash
python3 mayhem_solve.py traffic.pcapng init
```

The port 80 stream is a series of HTTP `POST` requests with binary bodies. The `Content-Type: */*` header and the old Chrome 96 user agent are typical of the default Havoc profile. The decisive clue is inside the body.

![Havoc registration packet](images/05_havoc_registration_packet.png)

Every request body starts with the same structure:

| Bytes | Field | Value here |
|-------|-------|------------|
| 0 to 3 | Packet size | `0x00000113` |
| 4 to 7 | Magic value | `0xdeadbeef` |
| 8 to 11 | Agent identifier | `0x0e9fb7d8` |
| 12 to 15 | Command identifier | `0x63` = 99, the registration command |
| 16 to 19 | Request identifier | `0` |

The magic value `0xdeadbeef` is the signature of the Havoc framework. Command 99 means this is the first message from a new agent.

### Step 5: recover the AES key and initialisation vector

```bash
python3 mayhem_solve.py traffic.pcapng keyiv
```

In Havoc, the registration packet carries the session secrets in clear text directly after the 20 byte header, followed by the encrypted agent information:

- 32 bytes: AES-256 key (bytes 20 to 51)
- 16 bytes: initialisation vector, used as the starting counter block (bytes 52 to 67)
- the rest: encrypted metadata

![AES key and IV](images/06_aes_key_and_iv.png)

| Item | Value |
|------|-------|
| AES-256 key | `946cf2f65ac2d2b868328a18dedcc296cc40fa28fab41a0c34dcc010984410ca` |
| Initialisation vector | `8cd00c3e349290565aaa5a8c3aacd430` |

> [!WARNING]
> Because the key travels next to the data it protects, everything after this packet can be read by any defender holding the capture.

### Step 6: decrypt the agent registration

```bash
python3 mayhem_solve.py traffic.pcapng meta
```

Decrypting the 211 byte block with AES-256-CTR proves the key is right: the first four bytes of the plaintext equal the agent identifier from the header, a built-in sanity check.

![Decrypted agent metadata](images/07_decrypted_agent_metadata.png)

| Field | Value |
|-------|-------|
| Hostname | `WIN-9H86M71MBE9` |
| User | `paco` |
| Domain | `clientserver.thm` |
| Internal IP | `10.0.2.38` |
| Process | `C:\Users\paco\Downloads\notepad.exe` |

This confirms that the fake Notepad is the running agent. In this capture every later packet also decrypts correctly when the counter starts at the IV, so no counter tracking was needed.

### Step 7: decrypt every operator command

```bash
python3 mayhem_solve.py traffic.pcapng tasks
```

The server answers agent check-ins with short messages. Most are 12 bytes and mean "no job". Eight are longer and carry the attacker's commands: a 12 byte header followed by an encrypted body holding the program path and arguments in UTF-16.

![Operator commands](images/08_operator_commands.png)

| Time (UTC) | Command | Purpose |
|------------|---------|---------|
| 04:22:07 AM | `ipconfig` | Network discovery |
| 04:22:22 AM | `systeminfo` | System discovery |
| 04:22:33 AM | `echo THM{HavOc_C2_DeCRypTing_is_Fun_Fun_FUN}` | Print the flag |
| 04:22:52 AM | `net user administrato WfD3hz3AXZ4n /add` | Create a new account |
| 04:23:27 AM | `net localgroup administrators administrato /add` | Make the account an administrator |
| 04:23:56 AM | `dir C:\Users\paco\Desktop\` | Look around |
| 04:24:08 AM | `dir C:\Users\paco\Desktop\Files\` | Look inside the folder |
| 04:24:20 AM | `type C:\Users\paco\Desktop\Files\clients.csv` | Read the file |

Each command is wrapped in `c:\windows\system32\cmd.exe /c`. The results come back in the next agent request, decrypted in the answers below.

---

## 7. Questions

### Question 1: SID of the user

> What is the SID of the user that the attacker is executing everything under?

```bash
python3 mayhem_solve.py traffic.pcapng whoami
```

At 04:21:55 AM UTC the agent sent its largest message, 5,781 bytes. Decrypted, it is a listing of the identity, group memberships and privileges of the current user.

![Question 1: SID](images/09_q1_user_sid.png)

The user is `CLIENTSERVER\paco`:

```text
S-1-5-21-679395392-3966376528-1349639417-1103
```

The relative identifier `1103` marks a regular domain account, and the list shows that `paco` is in `BUILTIN\Administrators`. That is why the attacker could later create accounts without privilege escalation.

> [!NOTE]
> This output has no matching command in the capture: the agent sent it without a visible task in clear text, so it is read as the output of a built-in identity check. The answer does not depend on it.

### Question 2: link-local IPv6 address

> What is the Link-local IPv6 Address of the server? Enter the answer exactly as you see it.

```bash
python3 mayhem_solve.py traffic.pcapng ipconfig
```

This is the output of `ipconfig` sent at 04:22:07 AM UTC and returned at 04:22:09 AM UTC.

![Question 2: IPv6](images/10_q2_link_local_ipv6.png)

```text
fe80::e134:1b0c:c8d5:3020%6
```

The answer is requested exactly as it appears, so the interface suffix `%6` is part of it.

### Question 3: the flag the attacker printed

> The attacker printed a flag for us to see. What is that flag?

```bash
python3 mayhem_solve.py traffic.pcapng flag
```

The `echo` command appears in the operator tasks and the output comes back in the next agent request.

![Question 3: printed flag](images/11_q3_printed_flag.png)

```text
THM{HavOc_C2_DeCRypTing_is_Fun_Fun_FUN}
```

### Question 4: the persistence account

> The attacker added a new account as a persistence mechanism. What is the username and password of that account? Format is username:password

```bash
python3 mayhem_solve.py traffic.pcapng persist
```

Two commands matter. The first creates the account, the second adds it to the local administrators group:

```text
net user administrato WfD3hz3AXZ4n /add
net localgroup administrators administrato /add
```

Both returned "The command completed successfully", so the account exists with administrator rights.

![Question 4: persistence confirmation](images/12_q4_persistence_confirmation.png)

The username is `administrato` (without the final `r`, probably a deliberate imitation of the real `administrator`) and the password is `WfD3hz3AXZ4n`.

```text
administrato:WfD3hz3AXZ4n
```

### Question 5: the important file

> The attacker found an important file on the server. What is the full path of that file?

```bash
python3 mayhem_solve.py traffic.pcapng files
```

The attacker listed the desktop, then the `Files` folder, and then read one file.

![Question 5: directory listing](images/13_q5_important_file.png)

The only file in `C:\Users\paco\Desktop\Files` is `clients.csv`, 555 bytes, last changed on 11/14/2023 at 08:14 PM local time. The attacker's next command was `type` on that exact file.

```text
C:\Users\paco\Desktop\Files\clients.csv
```

### Question 6: the flag inside the file

> What is the flag found inside the file from question 5?

```bash
python3 mayhem_solve.py traffic.pcapng csv
```

The output of `type` is the full content of `clients.csv`: usernames, passwords and email addresses of clients. The flag sits in the password column of the last row (`wrait9`).

![Question 6: final flag](images/14_q6_final_flag.png)

```text
THM{I_Can_SEE_ThE_fiL3_YoU_ToOk}
```

The file crossed the network inside the encrypted channel, which is why it only became readable after the key was recovered. Reading this file is the data theft the whole attack led to.

---

## 8. Timeline

```bash
python3 mayhem_solve.py traffic.pcapng timeline
```

![Timeline of activities](images/15_timeline_of_activities.png)

| Step | Time (UTC) | Tactic | Event |
|------|-----------|--------|-------|
| 1 | 04:21:31 AM | Execution | `install.ps1` downloaded by PowerShell |
| 2 | 04:21:35 AM | Command and Control | `notepad.exe` (Havoc Demon) downloaded and started |
| 3 | 04:21:35 AM | Command and Control | Agent registers, key and IV sent in clear text |
| 4 | 04:21:55 AM | Discovery | Identity, groups and privileges listed |
| 5 | 04:22:07 to 04:22:22 AM | Discovery | `ipconfig` and `systeminfo` |
| 6 | 04:22:33 AM | Execution | Flag printed with `echo` |
| 7 | 04:22:52 to 04:23:27 AM | Persistence | Local administrator `administrato` created |
| 8 | 04:23:56 to 04:24:08 AM | Discovery | Desktop and `Files` folder listed |
| 9 | 04:24:20 to 04:24:22 AM | Collection | `clients.csv` read and returned |

## 9. Indicators of compromise

| Type | Value |
|------|-------|
| Attacker address | `10.0.2.37` |
| Victim address | `10.0.2.38` |
| Staging port | TCP 1337 (Python `SimpleHTTP/0.6` server) |
| C2 port | TCP 80, HTTP `POST /` with magic bytes `de ad be ef` |
| Staging URL | `http://10.0.2.37:1337/install.ps1` |
| Payload URL | `http://10.0.2.37:1337/notepad.exe` |
| Payload path on victim | `C:\Users\paco\Downloads\notepad.exe` |
| Payload MD5 | `a13daa35fd7b873f87379a94b97168e2` |
| Payload SHA-256 | `99784f28e4e95f044d97e402bbf58f369c7c37f49dc5bf48e6b2e706181db3b7` |
| Agent identifier | `0x0e9fb7d8` |
| AES-256 key | `946cf2f65ac2d2b868328a18dedcc296cc40fa28fab41a0c34dcc010984410ca` |
| Persistence account | `administrato` (member of local Administrators) |
| User agent | `Mozilla/5.0 (Windows NT 6.1; WOW64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/96.0.4664.110 Safari/537.36` |

## 10. MITRE ATT&CK mapping

| Technique | ID | Where |
|-----------|----|-------|
| Command and Scripting Interpreter: PowerShell | T1059.001 | `install.ps1` stager |
| Command and Scripting Interpreter: Windows Command Shell | T1059.003 | Every task runs through `cmd.exe /c` |
| Ingress Tool Transfer | T1105 | `notepad.exe` pulled from `10.0.2.37:1337` |
| Masquerading: Match Legitimate Name or Location | T1036.005 | Havoc Demon named `notepad.exe` |
| Application Layer Protocol: Web Protocols | T1071.001 | HTTP `POST` C2 on port 80 |
| Encrypted Channel: Symmetric Cryptography | T1573.001 | AES-256-CTR |
| System Network Configuration Discovery | T1016 | `ipconfig` |
| System Information Discovery | T1082 | `systeminfo` |
| Create Account: Local Account | T1136.001 | `net user administrato ... /add` |
| Account Manipulation / local group | T1098 | `net localgroup administrators administrato /add` |
| File and Directory Discovery | T1083 | `dir` on Desktop and `Files` |
| Data from Local System | T1005 | `type clients.csv` |
| Exfiltration Over C2 Channel | T1041 | File content returned in the encrypted channel |

## 11. Detection and remediation

**Detection ideas**

- Alert on any process named `notepad.exe` running from a user Downloads folder instead of `C:\Windows\System32`.
- Alert on PowerShell using `Invoke-WebRequest` or `DownloadFile` to fetch an executable from an internal address on a nonstandard port.
- Alert on HTTP `POST` bodies that contain the four bytes `de ad be ef` at offset 4. This is a very low-noise network signature for Havoc.
- Alert on `net user ... /add` followed by `net localgroup administrators ... /add` on a workstation, and on any new account whose name imitates `administrator`.
- Watch Windows security events 4720 (account created) and 4732 (member added to a privileged group).

**Remediation**

1. Isolate `WIN-9H86M71MBE9` and collect memory before shutting it down.
2. Delete the `administrato` account and review all local administrators on the host.
3. Reset the password of `paco` and treat every password in `clients.csv` as exposed.
4. Block `10.0.2.37` at the firewall and hunt for the same hashes across the environment.
5. Remove local administrator rights from standard users and apply least privilege.

## 12. Reproduce it yourself

```bash
pip install cryptography
python3 scripts/mayhem_solve.py traffic.pcapng flows
python3 scripts/mayhem_solve.py traffic.pcapng init
python3 scripts/mayhem_solve.py traffic.pcapng keyiv
python3 scripts/mayhem_solve.py traffic.pcapng meta
python3 scripts/mayhem_solve.py traffic.pcapng tasks
python3 scripts/mayhem_solve.py traffic.pcapng whoami
python3 scripts/mayhem_solve.py traffic.pcapng ipconfig
python3 scripts/mayhem_solve.py traffic.pcapng flag
python3 scripts/mayhem_solve.py traffic.pcapng persist
python3 scripts/mayhem_solve.py traffic.pcapng files
python3 scripts/mayhem_solve.py traffic.pcapng csv
```

**Manual route with Wireshark and CyberChef**

1. In Wireshark, filter `tcp.port == 80`, choose *Follow TCP stream*, and export the raw bytes of each request and response body.
2. Take bytes 20 to 51 of the first request as the key and bytes 52 to 67 as the IV.
3. In CyberChef, use *AES Decrypt* with mode CTR, the key and IV as hexadecimal, and feed it the remaining bytes of each message. For server responses skip the first 12 bytes. For agent requests skip the first 20 bytes.

## 13. Lessons learned

- **Encryption is useless when the key travels next to the ciphertext.** A C2 channel that does this can be read completely by anyone who captured the traffic.
- **`de ad be ef` in HTTP request bodies** is a cheap and reliable network signature for Havoc in its default configuration.
- **Process names and paths tell the truth where file names do not.** A `notepad.exe` in the Downloads folder is never Notepad.
- **A standard user in the local Administrators group** gives the attacker persistence for free, as the two `net` commands show.
- **A full packet capture is worth keeping.** Three minutes of traffic were enough to rebuild the whole intrusion, including the data the attacker stole.

---

<div align="center">

**exploitcartel ⚡ the key was in the first packet**

</div>
