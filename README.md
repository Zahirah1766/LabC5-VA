# IKB21403 Vulnerability Analysis: Chapter 5 Enumeration Lab

**Student:** Siti Zahirah Amirah
**Class** L01-B04
**Course:** IKB21403 Vulnerability Analysis, UniKL MIIT
**Date performed:** 17 December 2026
**Challenges completed:** 1, 2, 3, 5, 9, 10, 16, 17, 18, 19 (10 challenges)

---

## 1. Lab Setup

| Item | Details |
|---|---|
| Attacker machine | Kali Linux (VirtualBox), hostname `Zahirah1706` |
| Victim machine | Metasploitable 2 (VirtualBox) |
| Victim IP address | `10.0.2.3` |
| Victim MAC address | `08:00:27:D9:08:51` (Oracle VirtualBox virtual NIC) |
| Tools used | `nmblookup`, `nmap`, `nslookup`, `dig`, `ping`, `nc`, `ftp`, `finger`, `rpcinfo` |

The victim IP was confirmed by running `ifconfig` on Metasploitable 2 (`eth0`, `inet addr:10.0.2.3`).

![Metasploitable 2 ifconfig](screenshots/00_setup_ifconfig.png)

> **Note:** All testing was performed only against my own isolated lab virtual machine.

---

## 2. Summary of Findings

| No. | Challenge | Command | Key Finding |
|---|---|---|---|
| 1 | NetBIOS Enumeration | `nmblookup -A 10.0.2.3` | Hostname `METASPLOITABLE`, workgroup `WORKGROUP`, file server service (`<20>`) enabled |
| 2 | Fast Nmap Scan | `nmap -F 10.0.2.3` | 18 open ports, including telnet, FTP, NFS, VNC, X11, MySQL, PostgreSQL |
| 3 | DNS Records | `nslookup`, `dig` (A, AAAA, MX, NS) | Cloudflare-hosted A/AAAA/NS records; null MX; open recursive DNS on the victim |
| 5 | TTL OS Fingerprinting | `ping -c 4 10.0.2.3` | TTL=64, so Linux/Unix |
| 9 | FTP Banner | `nc -nv 10.0.2.3 21` | `vsFTPd 2.3.4` (version with a known backdoor) |
| 10 | Anonymous FTP Login | `ftp 10.0.2.3` | Anonymous login allowed (`230 Login successful`), directory empty |
| 16 | Version Detection | `nmap -sV 10.0.2.3` | Many outdated services; bindshell on port 1524 |
| 17 | OS Detection | `sudo nmap -O 10.0.2.3` | Linux 2.6.X (2.6.9 to 2.6.33), 1 hop |
| 18 | Finger Enumeration | `finger @10.0.2.3`, `nmap -p 79 -sV` | Port 79 closed; finger service not running |
| 19 | RPC Info | `rpcinfo -p 10.0.2.3` | portmapper, status, nfs, nlockmgr, mountd exposed |

---

## 3. Challenge Details

### Challenge 1: NetBIOS Enumeration

**Objective:** Discover NetBIOS names and services running on the target.

**Command:**
```bash
nmblookup -A 10.0.2.3
```
`nmblookup -A` is the Linux equivalent of the Windows command `nbtstat -A <IP>`.

![Challenge 1](screenshots/01_netbios.png)

**Findings:**

| Name | Type | Meaning |
|---|---|---|
| `METASPLOITABLE <00>` | Unique | Workstation service / hostname |
| `METASPLOITABLE <03>` | Unique | Messenger service |
| `METASPLOITABLE <20>` | Unique | File server service (SMB enabled) |
| `WORKGROUP <00>` | Group | Workgroup name |
| `WORKGROUP <1e>` | Group | Browser election group |

**Interpretation:** The target reveals its hostname, workgroup, and the fact that file sharing (SMB) is running. An attacker can use this to confirm that SMB is available and plan further SMB enumeration.

**Mitigation:** Disable NetBIOS over TCP/IP if not needed, and block UDP 137 to 139 at the firewall.

---

### Challenge 2: Fast Nmap Scan

**Command:**
```bash
nmap -F 10.0.2.3
```

![Challenge 2](screenshots/02_nmap_fast.png)

**Findings:** The scan took 0.82 seconds. 18 ports were open and 82 were closed.

| Port | Service | Port | Service |
|---|---|---|---|
| 21 | ftp | 513 | login |
| 22 | ssh | 514 | shell |
| 23 | telnet | 2049 | nfs |
| 25 | smtp | 2121 | ccproxy-ftp |
| 53 | domain | 3306 | mysql |
| 80 | http | 5432 | postgresql |
| 111 | rpcbind | 5900 | vnc |
| 139 | netbios-ssn | 6000 | X11 |
| 445 | microsoft-ds | 8009 | ajp13 |

**Interpretation:** The target exposes a very large attack surface. Several services are insecure by design: telnet and the r-services (login/shell) send data in clear text, while NFS, VNC, X11 and the database ports should not be reachable from untrusted networks.

**Mitigation:** Close unused ports, replace telnet with SSH, and restrict database and remote-access services with a firewall.

---

### Challenge 3: DNS Records

**Objective:** Enumerate DNS records of a public domain (`example.com`).

**Commands:**
```bash
nslookup example.com
dig ANY example.com
dig A example.com
dig AAAA example.com
dig NS example.com
dig MX example.com
```

![Challenge 3: nslookup and dig ANY](screenshots/03a_dns_nslookup_any.png)
![Challenge 3: A record](screenshots/03b_dns_a.png)
![Challenge 3: AAAA record](screenshots/03c_dns_aaaa.png)
![Challenge 3: NS and MX records](screenshots/03d_dns_ns_mx.png)

**Findings:**

| Record | Result |
|---|---|
| A (IPv4) | `104.20.23.154`, `172.66.147.243` |
| AAAA (IPv6) | `2606:4700:10::ac42:93f3`, `2606:4700:10::6814:179a` |
| NS | `hera.ns.cloudflare.com`, `elliott.ns.cloudflare.com` |
| MX | `0 .` (null MX: the domain does not accept email) |

`dig ANY example.com` returned `status: NOTIMP` (0 answers). Many modern resolvers refuse ANY queries, so each record type was queried individually.

**Additional test against the victim's DNS service (port 53):**
```bash
dig @10.0.2.3 example.com
dig @10.0.2.3 -x 10.0.2.3
```
![Challenge 3: reverse lookup on victim DNS](screenshots/03e_dns_victim_ptr.png)
![Challenge 3: recursive query to victim DNS](screenshots/03f_dns_victim_recursive.png)

The victim's BIND server answered a query for an external domain (`ra` flag set), showing it acts as a **recursive resolver**. The reverse lookup returned `NXDOMAIN` (no PTR record).

**Interpretation:** The public DNS records show that the domain is hosted behind Cloudflare. An open recursive resolver on the victim can be abused for DNS amplification and cache snooping.

**Mitigation:** Disable recursion for external clients and restrict DNS queries to trusted networks.

---

### Challenge 5: TTL OS Fingerprinting

**Command:**
```bash
ping -c 4 10.0.2.3
```

![Challenge 5](screenshots/05_ttl_ping.png)

**Findings:** All four replies returned `ttl=64`, with 0% packet loss.

| TTL | OS guess |
|---|---|
| 64 | Linux / Unix |
| 128 | Windows |
| 255 | Cisco / BSD |

**Interpretation:** A TTL of 64 indicates the target is Linux/Unix, which matches the real OS. This is a quick passive-style fingerprint that needs no port scan.

**Mitigation:** TTL can be changed on the host, but this only provides weak obscurity. Rely on patching and firewalling instead.

---

### Challenge 9: FTP Banner

**Command:**
```bash
nc -nv 10.0.2.3 21
```

![Challenge 9](screenshots/09_ftp_banner.png)

**Findings:** Banner: `220 (vsFTPd 2.3.4)`. **Version noted: vsFTPd 2.3.4.** The later `421 Timeout` appeared only because the connection sat idle.

**Interpretation:** Banner grabbing reveals the exact software version. vsFTPd 2.3.4 is a version that was distributed with a malicious backdoor (CVE-2011-2523), so this is a high-risk finding.

**Mitigation:** Upgrade to a current, trusted version of vsFTPd (or another FTP server), and hide or customise service banners.

---

### Challenge 10: Anonymous FTP Login

**Command:**
```bash
ftp 10.0.2.3
```

![Challenge 10](screenshots/10_ftp_anonymous.png)

**Findings:** Logged in with username `anonymous` and received `230 Login successful`. The `ls` command returned an empty directory listing, so no readable files were found.

**Interpretation:** Anonymous FTP access is enabled. Even though the directory is empty, it allows anyone to authenticate without credentials, which could expose data or allow abuse if the permissions are misconfigured.

**Mitigation:** Disable anonymous login unless it is required, and apply read-only access to a dedicated public directory.

---

### Challenge 16: Version Detection

**Command:**
```bash
nmap -sV 10.0.2.3
```

![Challenge 16](screenshots/16_nmap_sv.png)

**Findings (selected):**

| Port | Service | Version |
|---|---|---|
| 21 | FTP | vsftpd 2.3.4 |
| 22 | SSH | OpenSSH 4.7p1 Debian 8ubuntu1 (protocol 2.0) |
| 23 | Telnet | Linux telnetd |
| 25 | SMTP | Postfix smtpd |
| 53 | DNS | ISC BIND 9.4.2 |
| 80 | HTTP | Apache httpd 2.2.8 ((Ubuntu) DAV/2) |
| 111 | RPC | rpcbind 2 (RPC #100000) |
| 139/445 | SMB | Samba smbd 3.X to 4.X (workgroup: WORKGROUP) |
| 512 | exec | netkit-rsh rexecd |
| 513 | login | OpenBSD or Solaris rlogind |
| 1099 | java-rmi | GNU Classpath grmiregistry |
| 1524 | bindshell | Metasploitable root shell |
| 2049 | NFS | 2-4 (RPC #100003) |
| 2121 | FTP | ProFTPD 1.3.1 |
| 3306 | MySQL | MySQL 5.0.51a-3ubuntu5 |
| 5432 | PostgreSQL | PostgreSQL DB 8.3.0 to 8.3.7 |
| 5900 | VNC | VNC (protocol 3.3) |
| 6667 | IRC | UnrealIRCd |
| 8009 | AJP | Apache Jserv (Protocol v1.3) |
| 8180 | HTTP | Apache Tomcat/Coyote JSP engine 1.1 |

Service info: hosts `metasploitable.localdomain`, `irc.Metasploitable.LAN`; OS: Unix, Linux.

**Interpretation:** Nearly every service runs a very old version with publicly known vulnerabilities. The `bindshell` on port 1524 is especially critical, because it is a ready-made root shell listener. Version numbers allow an attacker to search vulnerability databases for matching exploits.

**Mitigation:** Patch or upgrade all services, remove unnecessary ones, and never expose shell listeners.

---

### Challenge 17: OS Detection

**Command:**
```bash
sudo nmap -O 10.0.2.3
```

![Challenge 17](screenshots/17_nmap_os.png)

**Findings:**

| Item | Result |
|---|---|
| Device type | General purpose |
| Running | Linux 2.6.X |
| OS CPE | `cpe:/o:linux:linux_kernel:2.6` |
| OS details | Linux 2.6.9 to 2.6.33 |
| Network distance | 1 hop |

**Interpretation:** Nmap identified a Linux 2.6 kernel, which agrees with the TTL=64 result from Challenge 5. Kernel 2.6 is long out of support and has many known vulnerabilities.

**Mitigation:** Run a supported OS version with current security patches.

---

### Challenge 18: Finger Enumeration

**Commands:**
```bash
which finger
nmap -p 79 -sV 10.0.2.3
finger @10.0.2.3
```

![Challenge 18](screenshots/18_finger.png)

**Findings:** The `finger` client is installed on Kali (`/usr/bin/finger`). The scan shows `79/tcp closed finger`, so the finger service is not running on the target.

**Interpretation:** The finger service is disabled, so no logged-in users or account information can be enumerated this way. This is the secure configuration, since finger can leak usernames and login activity.

**Mitigation:** Keep finger disabled and block TCP 79 at the firewall.

---

### Challenge 19: RPC Info

**Command:**
```bash
rpcinfo -p 10.0.2.3
```

![Challenge 19](screenshots/19_rpcinfo.png)

**Findings:**

| Program | Service | Port |
|---|---|---|
| 100000 | portmapper | 111 (tcp/udp) |
| 100024 | status | 60912 (udp), 52703 (tcp) |
| 100003 | nfs (v2, v3, v4) | 2049 (tcp/udp) |
| 100021 | nlockmgr (v1, v3, v4) | 50622 (udp), 57782 (tcp) |
| 100005 | mountd (v1, v2, v3) | 42348 (udp), 38636 (tcp) |

**Interpretation:** The portmapper reveals which RPC services are running and on which ports. The presence of `nfs` and `mountd` shows that Network File System sharing is exposed, which is a lead for enumerating exported directories.

**Mitigation:** Block port 111 and the NFS/RPC ports from untrusted networks, and restrict NFS exports to specific trusted hosts.

---

## 4. Conclusion

Using only enumeration techniques, I identified the hostname, workgroup, operating system, all open ports, service versions, anonymous FTP access, and the exposed RPC/NFS services on the Metasploitable 2 machine. The results were consistent across tools: TTL and Nmap both pointed to Linux, and the service scans revealed multiple outdated and dangerous services (vsFTPd 2.3.4, a root bindshell, open recursive DNS). Enumeration is the step where an attacker turns a list of IPs into a detailed map of targets, so reducing the exposed services, hiding banners, patching software and restricting access with firewalls are the key defences.

## 5. References

- Nmap documentation: https://nmap.org/book/
- CVE-2011-2523 (vsFTPd 2.3.4 backdoor): https://nvd.nist.gov/vuln/detail/CVE-2011-2523
- Metasploitable 2: https://www.vulnhub.com/entry/metasploitable-2,29/
