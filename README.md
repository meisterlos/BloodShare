<p align="center">
  <img src="src/bloodshare/assets/logo.png" alt="BloodShare logo" width="180">
</p>

<h1 align="center">BloodShare</h1>

<p align="center">
  Active Directory SMB exposure assessment for Kali Linux
</p>

<p align="center">
  Discover domain computers, test SMB share permissions with the supplied credentials, and produce an HTML and CSV report.
</p>

---

BloodShare is a command-line assessment tool for authorized reviews of SMB file shares in Active Directory environments. It collects subnets and computer accounts from a domain controller, finds hosts that expose SMB, and checks which shares the supplied account can read or write. Results include share permissions, high-risk access, file paths, and credentials found in readable configuration files.

## Features

- Interactive prompts for the domain, username, password, and an optional domain controller
- Subnet and computer discovery from Active Directory, without entering a subnet manually
- Optional target list: scan the IP addresses or hostnames in a file and skip Active Directory computer discovery
- DNS resolution through the domain controller, plus ping and SMB port checks
- Protocol fallback when a service is unavailable:
  - LDAP: port 389, STARTTLS, LDAPS on 636, and Global Catalog on 3268 and 3269
  - SMB: port 445, then NetBIOS session service on port 139
- Authentication results with readable failure reasons
- Share inventory and read/write checks
- Anonymous and null-session access checks
- Share ACL review for Everyone, Authenticated Users, and Anonymous Logon
- Directory listing up to a configurable depth, 5 by default
- Detection of interesting files and cleartext secrets, including passwords and connection strings
- A self-contained HTML report with the BloodShare logo, summary cards, and filterable tabs
- CSV exports for subnets, computers, authentication, shares, ACLs, files, and secrets

## Installation

On Kali Linux or another Debian-based system:

```bash
git clone https://github.com/meisterlos/BloodShare.git
cd BloodShare
./install.sh
```

`install.sh` creates a local Python virtual environment, installs the required packages, and verifies that BloodShare can start.

### System packages

- `python3`
- `python3-venv`
- `python3-pip`
- `python3-dev`
- `iputils-ping`
- `ca-certificates`

### Python packages

- `impacket`
- `ldap3`
- `rich`
- `dnspython`

Python 3.10 or newer is required.

## Usage

Start the interactive session:

```bash
./bloodshare
```

BloodShare asks for:

1. Domain FQDN, for example `corp.local`
2. Domain username
3. Domain password
4. Domain controller IP address or hostname, optional
5. Target list file, optional
6. Results folder name

If the target list is left empty, BloodShare discovers computers from the domain controller.

### Command-line options

```bash
./bloodshare --domain corp.local -u 'CORP\auditor' --dc 10.20.0.10
```

```bash
./bloodshare --help
```

| Option | Description |
| --- | --- |
| `--domain` | Domain FQDN |
| `-u`, `--username` | Domain username |
| `-p`, `--password` | Password. Prefer entering it at the prompt |
| `--dc` | Domain controller IP address, hostname, or FQDN |
| `--targets`, `-T` | File containing one IP address or hostname per line |
| `--depth` | Directory crawl depth. Default: `5` |
| `--workers` | Parallel workers. Default: `25` |
| `-o`, `--output` | Parent directory for results |
| `-n`, `--name` | Results folder name |
| `-y`, `--yes` | Start without the confirmation prompt |

### Target list

To scan a prepared list of hosts directly:

```text
# ip.txt
10.20.0.10
10.20.0.21
fs01.corp.local
```

```bash
./bloodshare --targets ip.txt --domain corp.local -u auditor
```

Blank lines and lines beginning with `#` are ignored. Duplicate entries are removed.

## Workflow

1. **Discovery.** Query the domain controller over LDAP for subnets and computer objects, or load the supplied target list.
2. **Network checks.** Resolve hostnames through the domain DNS, test ICMP reachability, and check SMB ports 445 and 139.
3. **SMB assessment.** Sign in with the supplied credentials, list shares, and test read and write access.
4. **Permissions.** Check anonymous access and read share security descriptors when the account is allowed to retrieve them.
5. **Files and secrets.** List readable directories and inspect interesting files for exposed credentials.
6. **Reporting.** Write CSV files and the HTML summary report.

## Output

Each run creates a results folder. The default name is `BloodShare-MMDDYYYYHHMMSS`.

```text
BloodShare-12222026031500/
├── Summary-Report-corp.local.html
└── Results/
    ├── corp.local-Domain-Subnets.csv
    ├── corp.local-Domain-Computers.csv
    ├── corp.local-Domain-Computers-Pingable.csv
    ├── corp.local-Domain-Computers-Open445.csv
    ├── corp.local-Domain-Computers-Auth-Results.csv
    ├── corp.local-Shares-Inventory-All.csv
    ├── corp.local-Shares-Inventory-All-ACL.csv
    ├── corp.local-Shares-Inventory-Excessive-Privileges-Read.csv
    ├── corp.local-Shares-Inventory-Excessive-Privileges-Write.csv
    ├── corp.local-Shares-Inventory-Excessive-Privileges-HighRisk.csv
    ├── corp.local-Shares-Directory-Listings-Depth-5.csv
    ├── corp.local-Shares-Interesting-Files.csv
    ├── corp.local-Shares-Extracted-Secrets.csv
    └── Secrets/
```

The HTML report contains these tabs:

- **Shares & Permissions**
- **Hosts & Auth**
- **Subnets**
- **Secrets**
- **Interesting Files**

A sample report is included in [`BloodShare-SAMPLE/Summary-Report-corp.local.html`](BloodShare-SAMPLE/Summary-Report-corp.local.html). Its data is fictional.

## Project layout

```text
.
├── bloodshare              # launcher
├── install.sh              # dependency and environment setup
├── requirements.txt
├── pyproject.toml
├── src/bloodshare/         # application source
│   └── assets/logo.png
├── scripts/make_test_report.py
└── BloodShare-SAMPLE/      # sample report and CSV output
```

## Authorization

Use BloodShare only on systems and networks you are authorized to assess. The report can contain sensitive file paths and credentials recovered from readable shares. Store and share its output accordingly.
