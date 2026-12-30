# Home SIEM Project

## Intro

I built a SIEM for my home network using Wazuh. It collects logs from four machines and my network gateway, runs them against built-in and custom detection rules, and sends the serious alerts to my phone.

It started with a simple limit: my gateway only keeps so many logs, and it can only see traffic that passes through it. It can't tell me that someone logged into a server, changed a firewall file or added an SSH key. I wanted one place that could, and I wanted hands-on practice with the tools and triage a SOC role involves.

This writeup covers the setup, the rules I added, how I tested them, what the first real alerts turned out to be, and what the system still can't catch.

## Setup and method

The SIEM runs on an Ubuntu Server 24.04 virtual machine (4 vCPU, 8GB RAM, 60GB SSD) on my Proxmox server. I set it up between 25 November and 24 December 2026.

```mermaid
flowchart LR
    A[4 hosts with Wazuh agents] -->|encrypted, TCP 1514| M[Wazuh manager<br/>decoders and rules]
    G[UniFi gateway] -->|syslog, UDP 514| M
    M -->|every alert| I[Indexer<br/>7 days kept]
    I --> D[Dashboard]
    M -->|level 10 and above| P[Phone, through ntfy]
```

My first attempt used Ubuntu 26.04 and failed with "No space left on device", even though the disk had plenty of room. On 26.04, `/tmp` is held in RAM, and that release wasn't on Wazuh's supported list either. I rebuilt the VM on 24.04 and the install completed.

**Agents.** I installed Wazuh agents on the Proxmox host, the backup server, the VM that runs my apps and a Windows PC. An agent sees what happens inside a machine: logins, new users, file changes and installed packages. Agents always start the connection to the manager, so the monitored machines don't need any inbound ports opened.

**Gateway logs.** I can't install an agent on the gateway, so it sends its logs over syslog in CEF format. Wazuh wasn't decoding these, so I wrote a custom decoder. It uses one small decoder per field instead of one large pattern, because not every event has the same fields. With a single pattern, one missing field would make the whole match fail.

**Retention.** Alerts are kept for seven days. Wazuh stores them in two places, the indexer and flat files on the manager, so I needed an index policy for the first and a cleanup job for the second.

I used AI assistance for commands, troubleshooting, and drafting the rules and scripts. The writeup was also drafted with AI, from the notes I kept during each session, and I reviewed it myself. I decided what to monitor and what should alert me, ran everything on my own systems, and tested that the detections worked.

## The detection rules

Wazuh gives every alert a level, and anything at level 10 or above goes to my phone. I kept that cutoff high on purpose. If everything buzzed, I'd start ignoring it and miss the one that matters.

These are my main custom rules, on top of Wazuh's built-in ones:

| Rule | Level | Triggers on | Phone |
| --- | --- | --- | --- |
| 100100 | 3 | Any gateway event | No |
| 100101 | 6 | Admin activity on the gateway | No |
| 100102 | 10 | Security detection by the gateway | Yes |
| 100103 | 10 | Gateway event with severity 7 or higher | Yes |
| 100104 | 12 | Gateway login from an IP that isn't on my allowed list | Yes, urgent |
| 100106 | 5 | Single firewall block | No |
| 100107 | 10 | A burst of firewall blocks (set to 20 within 2 minutes) | Yes |
| 100108 | 5 | Known false positive from an IP reputation list | No |
| 100200 | 7 | A security fix is available that I haven't installed | No |
| 100300 | 10 | A certificate renewal failed | Yes |

I left out a rule that only applies to one of my own machines. The rules are in `local_rules.xml`, the decoder is in `local_decoder.xml`, and the script that sends phone alerts is `custom-ntfy.py`. On the server the script is installed as `custom-ntfy`, with no extension. Addresses and device details have been removed.

I also set up file integrity monitoring on the files an attacker would want to change, including VM and firewall configs, SSH key folders and scripts. A login with a stolen password looks normal, but adding an SSH key to get back in later would still show up.

## Findings

### Attack test

I ran a brute-force test against the SIEM's own VM, making 12 SSH login attempts with a username that doesn't exist.

![Eleven failed logins at level 5 and one brute-force alert at level 10](images/brute-force.png)

Each failed login is only level 5, because a one-off failure is usually a typo. On the 10th attempt, about 10 seconds in, rule 5712 recognised the pattern and raised a level 10 alert. No single line was serious, but the pattern was.

I then logged in properly from the same machine. That triggered rule 40112, "Multiple authentication failures followed by a success", at level 12.

![Alert details for rule 40112, with IP addresses hidden](images/success-after-failures.png)

This is the alert I care about most. Eleven failures and one success is worse than twelve failures, because it might mean the brute force worked. Both alerts reached my phone within the same minute as the test. The details above are from a repeat run two minutes later.

![Phone notifications for the level 10 and level 12 alerts](images/phone-alerts.png)

### Other detections

| What happened | Result |
| --- | --- |
| Changed the Proxmox firewall config | Caught by the file integrity scan, level 7 |
| Created a file in a folder watched in real time | Caught |
| Simulated a failed certificate renewal | Phone alert, level 10 |

The firewall alert included the exact change, shown here with the addresses replaced:

```diff
+ [ALIASES]
+
+ local_network <proxmox-host>
+
- IN ACCEPT -source <whole-home-network> -log nolog
+ IN ACCEPT -source <my-pc> -log nolog
+ IN ACCEPT -source <my-macbook> -log nolog
+ IN ACCEPT -source <my-phone> -log nolog
```

This was a real change I was making, not a staged one, and I explain it under [Reducing the attack surface](#reducing-the-attack-surface). I saved the file at 17:57 and the alert came at 18:51, a 54 minute gap that shows the cost of scanning hourly.

### What the real alerts turned out to be

Most of the work after setup was triage: finding out what an alert really was before deciding what to do about it.

| Alert | Cause | What I did |
| --- | --- | --- |
| Firewall blocks from an IoT camera, level 10 | Me opening the camera app. The camera tried to reach my own public IP, and my IoT rules blocked it | Kept the block. Single blocks now stay in the dashboard, and a burst still alerts me |
| "Network intrusion attempt" from a Google IP | Most likely a normal web reply to a smart home device, from an address on a reputation list | Lowered that exact combination only, so other hits on the list still alert me |
| About 900 vulnerabilities on one VM | Almost all came from two kernel packages, and many were old CVEs that didn't apply | Looked up the serious ones to see if they applied, and turned off a kernel feature nothing was using |

For the first two, I narrowed the rule instead of muting the source, so something is still watching. Checking CVEs by hand didn't scale either, so my two Debian servers now run a daily check that only lists fixes I can install.

Adding the certificate alert also exposed a problem I didn't know about. An old renewal job had been failing twice a day since August, and nothing had told me.

### Reducing the attack surface

Some packages Proxmox depends on had known vulnerabilities with no fix released yet. I couldn't patch them, so I limited who could reach them. The Proxmox firewall used to allow my whole network. It now allows three of my own devices and my VPN connections. I also had to set `local_network` to the server's own address, because Proxmox trusts the whole local network by default, even without a rule. I applied the change with an automatic undo after five minutes, so a mistake couldn't lock me out.

This broke the Proxmox web address, because it went through a reverse proxy on my apps VM, which was now blocked. Letting the proxy through would have been the easy fix. I pointed the address straight at Proxmox instead, because if one of the apps on that VM was compromised, I don't want Proxmox to be somewhere it can reach.

## What went wrong

- **I took my backup server offline.** I reused a network command and left another VM's ID in it, which gave two machines the same MAC address. Restoring the original address fixed it.
- **I ran commands on the wrong machine, twice.** I now label every step with the machine it belongs to, and my scripts check the hostname before doing anything.
- **My first file monitoring test showed nothing.** Restarting the agent resets its baseline, so my test change was treated as normal. The monitoring was fine and the test was wrong.
- **Phone alerts failed silently.** The config still had a placeholder in it, and alerts kept failing after I fixed that. A rewritten script with error logging got it working, but I never confirmed the second cause.

## Limitations

- **Slow brute force gets through.** Rule 5712 is set to 8 events from one IP within 2 minutes. Someone trying one password every five minutes wouldn't trigger it.
- **Seven days of history is short.** If I found out about a break-in a month later, the logs would be gone.
- **It shares hardware with what it monitors.** If the Proxmox server goes down, the SIEM goes with it.
- **Some file changes take up to an hour to show.** Proxmox keeps its config on a special filesystem that doesn't support real-time monitoring, so I scan it hourly.
- **Not everything is covered.** My MacBook and isolated lab VMs don't have agents.
- **The testing was small.** I tested one attack type from inside my own network, using rules that ship with Wazuh. That shows the pipeline works from log to phone, not that it would catch a skilled attacker.

## Conclusion

Installing the SIEM was the quick part. It became useful once I had cut the noise far enough that a phone alert meant something, and had tested that the alerts I was relying on really fired.

The lesson I'd carry into a real environment is that silence proves nothing. My phone alerts, a certificate renewal and my first file monitoring test all failed without telling me, and each looked the same as everything being fine.

Next I want to add a rule for slow brute-force attempts, move my certificate authority off the VM that runs my apps, and test more attack types than SSH. This also follows on from my [SSH honeypot project](https://github.com/Haydoso77/honeypot-project), where I said I'd want to run detection rules against live logs instead of analysing them in a batch at the end.
