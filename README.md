# NetScope

**Intelligent Network Port and Service Discovery & Analysis Tool**

NetScope finds open TCP ports on one machine, identifies the service behind each port, rates the risk and suggests a fix.
It uses only the Python standard library. Kali Linux is not needed.

> Scan only machines you own or have written permission to test.

![Scan results](screenshots/2-results.png)

## Requirements

- Python 3.9 or newer ([python.org](https://www.python.org/downloads/); on Windows tick "Add python.exe to PATH")
- Optional: [Nmap](https://nmap.org/download) for version detection (`--nmap`)

No `pip install` step.

## Run

On Linux, macOS or Kali use `python3` in place of `python`.

Command line:

```bash
python netscope.py 127.0.0.1
```

```bash
python netscope.py 192.168.1.1 -p 22,80,443,8000-8100 --nmap
```

Web dashboard, then open http://127.0.0.1:8000 :

```bash
python dashboard.py
```

If port 8000 is busy: `python dashboard.py 8765`.

## Safe demo

Terminal 1 starts fake FTP, SSH, Telnet and HTTP services that listen only on your own computer:

```bash
python demo_lab.py
```

Terminal 2 scans them:

```bash
python netscope.py 127.0.0.1 -p 2121,2222,2323,8081
```

## Tests

```bash
python -m unittest -v
```

## How it works

1. The host name is resolved to an IPv4 address.
2. A thread pool attempts a TCP connection to every port: connected = open, refused = closed, no answer = filtered.
3. On an open port NetScope reads the greeting. If the service stays silent, it sends `HEAD / HTTP/1.0`.
4. The service is identified from the greeting, or else guessed from the port number. The report says which.
5. A rule table assigns High, Medium or Low risk and a recommended fix.
6. Every scan is saved to `reports/` as JSON and CSV. The dashboard lists them as history.

## Files

| File | Purpose |
|---|---|
| `netscope.py` | Scanner, risk rules, reports, command line |
| `dashboard.py` | Local web dashboard |
| `demo_lab.py` | Fake services for demonstrations |
| `test_netscope.py` | Automated tests |

## Limitations

- TCP connect scan only: no SYN scan, UDP scan or OS detection.
- One host per scan, IPv4 only.
- Risk comes from the type of service, not from known vulnerabilities (CVEs) in its version.
- No TLS handshake, so encrypted services are identified by port number.
- A server can send a false banner.
- Scanning `127.0.0.1` also shows services that other computers cannot reach.
- Connections are visible in the target's logs.
- Tested on Linux and Windows. Not yet tested on Kali.
