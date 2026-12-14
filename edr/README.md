# EDR lab: detonation VM evidence collection (Python prototype)

```
HOST                                         GUEST (detonation VM, restored from a clean snapshot)
edr.host.orchestrator  --VBoxManage/vmrun--> Windows service EdrAgent (SYSTEM)
  reset VM > start > wait guest                 -> launches edr.guest.agent in the user session
  gateway (TCP/TLS, hash-chain check) <-------- agent: ETW | screenshots | persistence diff
  copy + launch sample                          shipper: batches + acks + resend + artifact upload
  host-side screenshots / VM memory dump
  stop agent > reset VM > run.json
evidence/<program>_dynamic/     (<program>_static when it was not run; _2, _3 on a repeat)
    results/    report.html (start here), network_report.html, process_tree.html,
                network_nic*.pcap, host_*.png, screen_NN.jpg, recording.webm, scores.json
    run.json, events.jsonl, alerts.jsonl, artifacts/, static/
```

Everything that depends on the VM lives in `config.yaml` (`active_vm` + `vms:` profiles).
Guest events include ETW and sampled process activity; each completed run also gets
`process_tree.json` and a self-contained `process_tree.html` report with parentage,
latest/peak CPU, working-set memory, I/O totals, threads and handles.
CPU usage is expressed relative to one logical CPU; inaccessible protected
processes may have incomplete fields.

## Network capture and report

Every run records network activity twice, and `network_report.html` joins the two.

| | Packets | Guest events |
| --- | --- | --- |
| Source | VirtualBox's own adapter trace, outside the guest | ETW `Kernel-Network` and `DNS-Client`, inside the guest |
| File | `network_nic<N>.pcap`, one per adapter; opens in Wireshark | `events.jsonl` |
| Knows | every packet, DNS answers, HTTP requests, TLS server names | **which process** owns a connection |
| Weakness | does not know the process; encrypted content stays encrypted | rate-limited; a sample with admin rights can tamper with it |

1. **Capture.** After the clean snapshot is restored and before the VM boots, the
   orchestrator turns on the adapter trace, so the first packet is included and
   nothing runs in the guest that a sample could find. Restoring the snapshot
   after the run turns it off again. `collect.network_capture` controls it.
   VMware profiles have no equivalent; those runs use guest events only.
2. **Read.** `host/pcap_reader.py` (no Npcap, Wireshark or Scapy needed) groups
   packets into connections and reads what is sent in clear: DNS questions and
   answers, HTTP request and status, whether a reply starts with `MZ`, and the
   server name from the TLS handshake. TLS is not decrypted.
3. **Attribute.** A connection has the same protocol, addresses and ports in both
   sources, so that tuple links a packet flow to a PID. `edr/attribution.py` finds
   the sample's process and everything it started.
4. **Report.** Findings: internet contact, uncommon ports, addresses no name was
   given for, executable downloads, clear-text POSTs, large uploads, probing of
   internal hosts, generated-looking domains, and beaconing (5 or more connections
   to one destination at a steady interval). The lab's own traffic - the EDR
   gateway and SSH from the host - is counted but left out.
5. **Score.** Only findings tied to the sample's process tree add points to the
   dynamic score, at most 50. Traffic with no known process is shown, not scored.

Packet times count from VM power-on, not from the calendar. Use `events.jsonl` for
wall-clock time, and note that ETW can lag by tens of seconds during boot.

The capture is a raw recording and can contain the sample itself and anything the
guest sent, including credentials typed in it. Handle it like the sample.

**An adapter attached to NAT gives the sample real internet access.** Check with
`VBoxManage showvminfo <vm>`; use a host-only network, optionally with a simulator
such as INetSim, unless live contact is intended and permitted.

## Windows guest installer
Install Inno Setup 6 on the host. From the repository root, build the installer:
`ISCC.exe .\edr\installer\EDR-Setup.iss`
The output is `edr\installer\output\DaOrcs-EDR-Sandbox-Setup.exe`. Copy and run it
as Administrator inside the isolated guest. It installs guest dependencies,
registers and starts the `EdrAgent` Windows service, and writes setup details to
`C:\ProgramData\EDR\logs\setup.log`. Python 3.10+ must be installed for all users,
available as `python.exe` on PATH, and able to reach package indexes during setup.

The service is set to **Automatic** and appears in `services.msc` as **EDR Agent
(detonation VM)**. It launches the sensor agent in the active interactive desktop
session (so screenshots can work); keep the VM's analysis user auto-logged in.
After changing `edr\config.yaml`, restart the service from Services. The installer
preserves that config on upgrades and removes the service on uninstall.

## 1. Build the golden image (once)
1. Windows VM with an **auto-login** user (the config's `guest_user`), Python 3.10+, and a folder `E:\Samples` on its own volume (off the system disk).
   Guest-side control runs over the guest's **sshd** (`transport: ssh`), so VirtualBox Guest Additions are *not* required — they are only needed if you switch the profile back to `transport: guestcontrol`. OpenSSH Server must be installed and set to Automatic in the guest.
2. From the repository root on the host, create a bundle with
   `Compress-Archive -Path @('.\edr', '.\logos') -DestinationPath .\edr-vm-bundle.zip -Force`.
   Transfer the zip to the guest, extract it to `C:\ProgramData\EDR\app`, so the
   package is at `C:\ProgramData\EDR\app\edr`.
3. In an elevated PowerShell opened at `C:\ProgramData\EDR\app`, install guest
   dependencies with `pip install -r edr\requirements-guest.txt`, then run:
   `$pyScripts = python -c "import sys; from pathlib import Path; print(Path(sys.prefix) / 'Scripts' / 'pywin32_postinstall.py')"`
   `python $pyScripts -install`
4. Edit `edr\config.yaml`: set `gateway.connect_host` to the host's address on the
   host-only network.
5. Install the service (elevated prompt, from `C:\ProgramData\EDR\app`):
   `python edr\guest\edr_agent_service.py --startup auto install`
6. Shut the VM down, then on the host:
   `python -m edr.host.orchestrator snapshot take edr-clean`

## 2. Run the benign process-tree demo (optional)
Install AutoHotkey v2 in the isolated guest. On the host, from the repository
root, install host dependencies and set the guest password:
`pip install -r edr\requirements-host.txt`
`$env:EDR_GUEST_PASSWORD = '<guest password>'`
Allow TCP port 9444 through the host firewall on the host-only interface only.
Then start a short benign collection run:
`python -m edr.host.orchestrator run C:\Windows\System32\notepad.exe --duration 90`.
When the VM opens and the
observation window begins, run
`C:\ProgramData\EDR\app\edr\tests\ahk\edr_process_demo.ahk` in the guest as the
logged-in analysis user and press **Ctrl+Alt+E**.
It opens a visible Command Prompt and runs only `whoami`, `hostname`, and a loopback
`ping` held open for about 30 seconds. The AHK launcher records its CMD PID in
`%TEMP%\edr_demo.log`; the EDR agent records process/resource events and screenshots. Close
the CMD window after the demo. Process command lines are retained in the evidence, so
use only test data. This is a manual test harness, not a startup task. Open
`results\process_tree.html` from the evidence directory printed by the host command.

## 3. Connect the endpoint agent to EDR
The endpoint agent publishes `sample_start`, ordered `sample_chunk`, and
`sample_complete` messages to Kafka. Configure its `kafka.bootstrap_servers`
with the host-only address (for example `192.168.56.1:9092`) and
`kafka.topic: analysis-artifacts`. The EDR host consumes from the same broker
and topic using `intake.kafka` in `edr\config.yaml`; Kafka must be reachable
from both the endpoint and the EDR host.

Start the host-side intake in its own terminal from the repository root:
`python -m edr.host.bridge --config edr\config.yaml consume`
It reassembles chunks in `edr\inbox`, verifies the SHA-256 and declared size,
then commits the Kafka offset. Arrival never starts a sample. With
`auto.static_analysis` (the default) the receiver runs the static analysis on each
new file by itself, one at a time. Review the queue:

```
python -m edr.host.bridge --config edr\config.yaml list
python -m edr.host.bridge --config edr\config.yaml process <sha256>
```

The process command runs static analysis first and asks before starting the
detonation VM. In a non-interactive run, add `--approve-dynamic` only when
detonation is explicitly authorized. A declined sample remains queued. The
final EDR evidence includes `intake.json` and the endpoint metadata, with the
same sample hash recorded in the run summary. Kafka and the static analyzer
stay host-side; the guest receives only the explicitly approved sample and EDR
telemetry commands.

## 4. Static analysis and threat scores
By default (`static_analysis.mode: cli`) the EDR runs `build-ucrt\static_analyzer.exe`
itself before VM execution: no server is needed. With `mode: api` it posts the
sample to the static analyzer API instead. Only then, start that API in its own
host process, bound to loopback:
`python\.venv\Scripts\python.exe server.py --host 127.0.0.1 --port 60025`
Keep it on `127.0.0.1`: the VM connects to the EDR gateway through the
host-only address (usually `192.168.56.1:9444`), but does not need access to the
unauthenticated static-analysis API.

The static score is the analyzer model's `malicious_probability` scaled to
0–100; it is unavailable when that model phase is skipped or has low/failed
coverage. The dynamic score is a separate, explainable 0–100 heuristic:

- startup changes and new files, when the sample made them. A change by another
  program is listed under `changes_by_other_programs` and scores nothing; one
  with no known author scores less;
- telling command lines of the sample's processes (`edr/behaviour.py`, the same
  rules as in the endpoint agent);
- ransomware: bait documents changed, mass renaming, or the same note in many folders;
- code injection: a thread started inside another program. What that program does
  afterwards counts as the sample's doing. Process hollowing is not seen;
- programs it left behind that the static model calls malicious;
- network findings tied to the sample.

The static side also lists YARA matches, capa capabilities, suspicious Windows
functions and addresses in the file. They are evidence for the analyst and change
no score. capa needs minutes for a file of several MB; after
`static_analysis.capa_timeout_seconds` the rest is shown without it.

Files and tasks Windows
rewrites in every run are listed under `ignored_windows_changes` instead of being
scored. If the sample was never seen starting, the label is `sample_not_executed`
and there is no score. It is not a calibrated probability, and no observed
indicators does not mean a sample is safe. Both results and their evidence are
saved to `scores.json` and `run.json`.

The CLI shows the static result and asks before executing the sample. `--approve-dynamic`
is the explicit approval for non-interactive use; without a terminal or that
flag, it records the static result but does not boot the VM. Use `--skip-static`
to continue without the analyzer API, still requiring approval for execution.
The direct orchestrator command still accepts a local sample path; use the
bridge command above to process endpoint-agent samples from Kafka.

### Other files than programs
Pictures, PDFs, ZIP, shortcuts, scripts and Office documents are read by
`edr/host/filetypes.py`: a program hidden behind the end of a picture, programs and
misleading names inside an archive, the command a shortcut starts, actions in a PDF.
A picture is never run in the sandbox.

### Emulation in the Qiling VM
With `static_analysis.emulation` a program is also run on an emulated processor in the
VM of the Qiling page (`TestingVM`, with its `python3`). It shows Windows calls, addresses
and unpacked memory, and changes no score. `emulation_start_vm` starts the VM for a run and
shuts it down again; with little free memory it gets less, down to 1 GB, and its normal
size back afterwards. Below that, the report says that the emulation was skipped.

### MITRE ATT&CK and indicators

The report shows the techniques of a run as a matrix, and for each one: why it is listed, how to
detect it (ATT&CK, with CAR analytics where they exist), how to prevent it, and the D3FEND
counter-measures. The colour says how sure it is: seen in the sandbox, possible from the code,
or guessed by the emulator. The texts are in `edr/host/data/mitre.json`; `python
edr/tools/build_mitre.py` makes that file again from the ATT&CK and CAR copies on this PC
(`--fetch` also asks D3FEND about new techniques).

`results/iocs.csv` and `iocs.json` list the indicators: hashes, public addresses, names, URLs,
written files, registry keys, tasks, and mutexes. An indicator says where to look further; it
does not say that the address is malicious.

### Threat level
`edr/host/threat.py` joins everything into one number for the report, the console and the
CTI server: 75 or more is malicious, 40 or more suspicious. It lists the reason for each
part and what was not checked. The model alone never makes a file malicious.

## 5. Run a detonation (host)
```
set EDR_GUEST_PASSWORD=...
pip install -r edr\requirements-host.txt
python -m edr.host.orchestrator vms                  # list profiles, * = active
python -m edr.host.orchestrator run C:\samples\sample.exe --duration 120
python -m edr.host.orchestrator --vm win10-vmware run sample.exe
```
Type `y` at the approval prompt to detonate. Allow gateway port 9444 through the
host firewall on the host-only network only.

## 6. Debug without the service
In the guest, from `C:\ProgramData\EDR\app`:
`python -m edr.guest.agent --config edr\config.yaml -v` (run as admin, in the desktop session).

## Tests (no Windows or VM needed)
`python tests/test_pipeline.py`, `python tests/test_orchestrator_fake_vm.py`,
`python tests/test_process_tree.py`, `python tests/test_scoring.py`,
`python tests/test_network_report.py`, and
`python tests/test_bridge.py`

## Verdicts
Every decision is made on this host and signed here; an agent acts on nothing else.
It is yours unless you switch on a rule under `auto` (Settings, "Automatic"). All are
off by default, and the receiver (`consume`) must be running for them to work:

| Rule | What it does | When |
| --- | --- | --- |
| `block_malicious` | blocks | threat intelligence says `malicious`, or the model says `malicious` **and** the sandbox gave 60 or more |
| `release_known` | releases | CIRCL lists the file as a known program, and neither the model, the sandbox (25 or more) nor another service speaks against it |
| `release_trusted` | releases | Windows confirms the signature of a publisher in `trusted_publishers`, and neither the model nor threat intelligence warns |

The first two also decide files that were already waiting. A decision that exists is never
changed, and when the evidence disagrees the file waits for you. The page shows which
decisions were automatic, with the reason, under "Blocked and released".

`static_analysis.threat_intel` asks VirusTotal, MalwareBazaar, ThreatFox, URLhaus, OTX and
CIRCL about the file, with the keys from the console. Only the SHA-256 is sent.

"Add to CTI server" on an analysis puts its report, screenshots and network capture in
`stix-server/exported_evidence`, where everyone with a login to that server can read them.
The program is not included, and this does not upload anything to MEGA.

`auto.sandbox` also runs undecided files in the sandbox, one at a time, without internet,
when no sandbox VM is running and enough memory is free.

### Blocklist
Hashes that are known to be bad, whether a PC ever sent the file or not:
```
python -m edr.host.bridge --config edr\config.yaml blocklist add hashes.txt   # or - for typed text
python -m edr.host.bridge --config edr\config.yaml blocklist remove <sha256>
python -m edr.host.bridge --config edr\config.yaml blocklist list
```
One SHA-256 per line, with an optional note. Agents from 0.12.0 search the PC for them and
move a match to quarantine; it can be released again. Known Windows files and programs of
trusted publishers are refused.

After `process`, tell every endpoint agent:
```
python -m edr.host.bridge --config edr\config.yaml keygen                       # once; prints the public key
python -m edr.host.bridge --config edr\config.yaml verdict <sha256> malicious   # block everywhere
python -m edr.host.bridge --config edr\config.yaml verdict <sha256> benign      # release from quarantine
```
`keygen` never replaces an existing key. Keep `edr/keys/` private and backed up:
whoever has it can release malware on every endpoint. A dynamic score labelled
`incomplete` or `sample_not_executed` is no basis for a `benign` verdict.

"Sent" means that Kafka has the verdict. Each agent (0.11.0 or newer) then reports
what it did: `quarantined`, `restored`, `not_present` or `failed`. The page shows the
answer of every PC and calls a file blocked only when an agent said so.

## Commands to one endpoint
```
python -m edr.host.bridge --config edr\config.yaml command <agent id> isolate   # only Kafka stays reachable
python -m edr.host.bridge --config edr\config.yaml command <agent id> release
python -m edr.host.bridge --config edr\config.yaml command <agent id> kill --pid 1234 --started 1797259045.16
```
Signed with the verdict key, for one agent, and carried out once. A kill expires after
ten minutes, isolate and release after seven days. The agent ids, the alerts and the
answers are in `inbox/endpoints/`. Kafka does not prove who sent a message, so what an
agent reports is a claim: it is shown to you and nothing is decided from it.

## Known limits
- **Never delete a Kafka topic on a Windows broker.** Kafka cannot rename files that
  are in use there: the broker shuts down, and again on every start until the
  topic's folders are removed from `log.dirs` by hand.
- The sample is launched only after the guest's file and registry baseline is done
  (`run.sensors_timeout`); this adds a minute or more per run.
- `run.update_guest` copies `edr/guest` and the settings into the sandbox before each run,
  so the snapshot needs no rebuild for them. If the copy fails, the run goes on with the
  sensors in the snapshot and the log says `guest_not_updated`.
- `run.auto_click` presses Enter and Alt+A, N, I and Y (Agree, Next, Install, Yes). It cannot
  fill in a page, or press a button that has no such key.
- VMware parts are untested here: verify ETW provider GUIDs (`logman query providers`) and the `VBoxManage guestcontrol` syntax for your version.
- Shipper buffers in memory only (no disk spool): a long gateway outage drops events (visible as a seq gap).
- Not included yet: API hook DLL, kernel driver/minifilter, RWX memory dumper, process-tree-scoped filtering.
- Python in the guest is itself an artifact a sample can detect; port sensors to C once the design is stable.

## The EDR page in the web console

`.\admin-panel.ps1`, then **Endpoints > EDR**. It shows the received files, runs
the static analysis or a sandbox run, opens the reports, and sends verdicts. It
starts the same `edr.host.bridge` commands as a terminal.

- A sandbox run always needs a second click, and has no internet unless you
  switch it on for that run (`run.internet` sets the default; `--internet` and
  `--no-internet` do the same in a terminal).
- **Settings** edits the common options of `edr/config.yaml` and keeps its
  comments. The next run uses them; file size and Kafka address also need a
  receiver restart, which the page offers. The sensor settings (`agent:`) are
  changed in the file only.
- **Endpoints** lists the PCs with an agent and the suspicious programs seen running
  on them. From there you can end a program, or cut one PC off and reconnect it.
- **Stop** ends a run, saves what it collected and resets the sandbox.

## What a run guarantees

- One sandbox run at a time (`evidence/.sandbox.lock`, freed by Windows if the
  process dies).
- `run.json` is written at the start, so a run that was cut off shows as
  `interrupted`. A run that could not start the program is `failed` and has no
  score. In both cases the sample stays in the queue.
- If the PC is short of memory the sandbox gets less than usual, never below
  `min_memory_mb`; below that the run is refused with the reason.
- The static result names the verified publisher. It is shown to the analyst
  and is never part of a score.
