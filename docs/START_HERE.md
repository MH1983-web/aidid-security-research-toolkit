# Start here — no security background needed

This toolkit helps you understand saved sign-in records, network reports, website settings, and file changes. It checks the files you give it. It does not scan your computer for every problem or tell you that a computer is completely safe.

## Get it running

1. Install Python 3.11 or newer from [python.org](https://www.python.org/downloads/). On Windows, enable the installer option that makes Python available from the terminal if offered.
2. Download this repository using GitHub's **Code → Download ZIP** button, then extract it. You do not need Git or a GitHub account to use a public ZIP download.
3. Open a terminal in the extracted folder. That is the folder containing `README.md` and `aidid_security`.
4. Start the guide:

```bash
python3 -m aidid_security start
```

On Windows, try `py -m aidid_security start` or `python -m aidid_security start` if `python3` is not recognized. On macOS, open Terminal and use `cd` followed by the extracted folder's path. On Windows, open the folder in File Explorer, type `powershell` into the address bar, and press Enter.

## Try a practice example

Choose **1 — Review sign-in attempts**. Press Enter at the file prompt to use the supplied fictional example. The guide will explain what it found and what to check next. To save a readable report, enter a new filename such as `login-review.html`. Open that file in a browser. No web server, account, or internet connection is needed to read it.

You will see that one fictional connection made five unsuccessful sign-in attempts, followed by a successful sign-in. This deserves a closer look, but it does not prove an attacker gained access. A person correcting mistakes can produce similar records.

The guide never overwrites an existing report. Choose a new filename on another run. Blank at the save prompt skips saving.

## Which option should I choose?

| Your question | Menu choice | What you need |
| --- | --- | --- |
| Were there repeated failed logins? | 1 | A supported SSH log; practice example included |
| Which services were reachable in a previous scan? | 2 | An existing Nmap XML report; practice example included |
| Did reachable services change between two checks? | 3 | Two matching scan reports; practice examples included |
| Do these website response settings need review? | 4 | One saved HTTP response header block; practice example included |
| What connections appear in saved network traffic? | 5 | A supported classic PCAP file from your IT contact |
| Can I record what these files look like now? | 6 | A small folder you are allowed to read |
| Which files changed since that record? | 7 | The same folder and your earlier baseline JSON |

Real evidence often contains private information. Keep it on your own computer and do not upload it to this public repository. Ask your IT contact for an appropriate export if you do not have one; do not guess a conversion format.

## Understand the words

| Term | Plain meaning |
| --- | --- |
| Log | A record of what a system reported happening |
| IP address | An address used for network communication; it does not reliably identify a person |
| Port | A numbered entry point for a network service |
| XML / JSON | Structured file formats used by software |
| Header | A setting sent with a website response that can affect browser behavior |
| PCAP | A file containing captured network packets |
| SHA-256 fingerprint | A value used to compare exact file contents |
| Baseline | A saved record used as the starting point for a later comparison |
| Review signal | Something worth investigating; not proof of an attack |

## If something goes wrong

- **Python is not recognized:** install Python, reopen the terminal, and try `py` on Windows.
- **No module named aidid_security:** open the terminal in the extracted repository folder, not its parent folder.
- **File not found:** check the filename or paste its full path. Quoted paths with spaces are accepted by the guide.
- **Unsupported format:** the file does not match this version's supported format. See [input formats](INPUT_FORMATS.md) or ask your IT contact.
- **Cannot save:** choose a new filename in a folder you can write to. Existing reports are never replaced.

When sharing results with an IT professional, include the readable report and explain where the evidence came from and when it was collected. A finding needs context before anyone decides to block access or change a system.
