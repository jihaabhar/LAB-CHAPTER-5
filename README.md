# IKB21403 Vulnerability Analysis — Chapter 5: Enumeration

**Name:** NUR NAJIHAH ABHAR (52215125154)
**Class:** L01-B04  
**Target Machine:** Metasploitable 2 (`192.168.56.106`)  
**Attacker Machine:** Kali Linux (`192.168.56.105`, `eth0`)  
**Submission Date:** 18 December 2026

---

## Lab Setup

Before running any scans, I booted Metasploitable 2 and logged in as `msfadmin`. I checked its network configuration with `ifconfig` so I knew exactly which address I was targeting.

<img width="795" height="582" alt="Screenshot 2026-12-18 215210" src="https://github.com/user-attachments/assets/67864081-35bf-483d-8ed4-9b3fb18d2c70" />

```text
eth0      Link encap:Ethernet  HWaddr 08:00:27:34:90:62
          inet addr:192.168.56.106  Bcast:192.168.56.255  Mask:255.255.255.0
          inet6 addr: fe80::a00:27ff:fe34:9062/64 Scope:Link
          UP BROADCAST RUNNING MULTICAST  MTU:1500  Metric:1
          RX packets:17 errors:0 dropped:0 overruns:0 frame:0
          TX packets:29 errors:0 dropped:0 overruns:0 carrier:0

lo        Link encap:Local Loopback
          inet addr:127.0.0.1  Mask:255.0.0.0
          inet6 addr: ::1/128 Scope:Host
```

So the victim is **192.168.56.106**, with MAC `08:00:27:34:90:62` (VirtualBox OUI) and IPv6 link-local `fe80::a00:27ff:fe34:9062`. On Kali, `ip a` confirmed my host-only interface `eth0` is `192.168.56.105`, which puts both machines on the same subnet.

<img width="737" height="591" alt="Screenshot 2026-12-18 204755" src="https://github.com/user-attachments/assets/95d501df-f06b-4bfd-89b6-344857650852" />

---

## Section A — Basic Enumeration

### Challenge 1 — NetBIOS Enumeration

I started simple with `nbtscan 192.168.56.106`.

```text
192.168.56.106   METASPLOITABLE   <server>   METASPLOITABLE   00:00:00:00:00:00
```

The host announced itself as `METASPLOITABLE` with the server role. The MAC came back as all zeros, which is normal for NetBIOS replies on a virtualised network — it doesn't affect the hostname discovery. The takeaway is that NetBIOS is enabled and leaks the hostname without any authentication.

<img width="703" height="126" alt="Screenshot 2026-12-18 205129" src="https://github.com/user-attachments/assets/bfffeeb7-6f98-48e7-ad52-3dd10610ce60" />


### Challenge 2 — Fast Nmap Scan

Next I ran a quick top-ports scan to get a feel for the attack surface:

```bash
nmap -n -F 192.168.56.106 | tee c02.txt
```
<img width="657" height="462" alt="Screenshot 2026-12-18 204827" src="https://github.com/user-attachments/assets/7425dc74-1b38-4056-b886-1458ea137be7" />


It returned 19 open TCP ports: `21, 22, 23, 25, 53, 80, 111, 139, 445, 512, 513, 514, 2049, 2121, 3306, 5432, 5900, 6000, 8009`, with 82 closed. MAC again `08:00:27:34:90:62`.

That is a very busy host — FTP, SSH, Telnet, SMTP, DNS, HTTP, RPC, SMB, NFS, MySQL, PostgreSQL, VNC, X11, and Tomcat all listening. This already tells me Metasploitable 2 is intentionally packed with services. The limitation here is that `-F` only covers the top 100 ports, so a full sweep would be needed to be completely sure of the port list.

### Challenge 4 — SNMPwalk (Negative)

I tried `snmpwalk -v1 -c public 192.168.56.106` and got:

```text
Timeout: No Response from 192.168.56.106
```

No SNMP agent replied. I recorded this as a negative finding — SNMP enumeration isn't possible on this target.

<img width="708" height="103" alt="Screenshot 2026-12-18 205351" src="https://github.com/user-attachments/assets/875c08bf-f23a-45fd-8d9f-1a64054cb4c6" />

### Challenge 5 — TTL OS Fingerprinting

A simple ping was enough to start guessing the OS:

```bash
ping -c 4 192.168.56.106 | tee c05.txt
```
<img width="631" height="188" alt="Screenshot 2026-12-18 204836" src="https://github.com/user-attachments/assets/53a260d3-8e57-4573-8476-04fe2ba31a3e" />

```text
64 bytes from 192.168.56.106: icmp_seq=1 ttl=64 time=13.8 ms
64 bytes from 192.168.56.106: icmp_seq=2 ttl=64 time=1.39 ms
64 bytes from 192.168.56.106: icmp_seq=3 ttl=64 time=1.17 ms
64 bytes from 192.168.56.106: icmp_seq=4 ttl=64 time=1.12 ms
4 packets transmitted, 4 received, 0% packet loss
```

TTL of 64 is the default for Linux/Unix (Windows is 128, Cisco/BSD 255). With only one hop between us, the target is Linux. It doesn't tell me the exact distro or kernel, so I kept this as supporting evidence for later OS checks.

### Challenge 6 — Anonymous LDAP Query (Negative)

I tried `ldapsearch -x -H ldap://192.168.56.106 -b "dc=example,dc=com"` and got:

```text
ldap_sasl_bind(SIMPLE): Can't contact LDAP server (-1)
```
<img width="708" height="146" alt="Screenshot 2026-12-18 205351" src="https://github.com/user-attachments/assets/e73702e2-cefa-4e3e-8d60-bffe3e448eed" />


There is no LDAP service on port 389. Negative result.

### Challenge 7 — SMTP VRFY

I connected to port 25 with netcat and manually issued VRFY commands:

```text
220 metasploitable.localdomain ESMTP Postfix (Ubuntu)
VRFY root
252 2.0.0 root
VRFY msfadmin
252 2.0.0 msfadmin
VRFY fakeuser123
550 5.1.1 <fakeuser123>: Recipient address rejected: User unknown in local recipient table
```
<img width="725" height="205" alt="Screenshot 2026-12-18 204857" src="https://github.com/user-attachments/assets/05dbc2f0-ab83-400a-8bfa-2b0e8cfd9356" />

The server confirmed `root` and `msfadmin` exist, and rejected `fakeuser123`. That is a solid username enumeration leak. VRFY only confirms existence — it doesn't give me passwords or privileges — so I cross-referenced the usernames later with the SMB enumeration from enum4linux.

### Challenge 8 — NTP Enumeration (Negative)

Ran the NTP NSE script:

```bash
sudo nmap -n -sU -p123 --script=ntp-info 192.168.56.106
```

```text
123/udp closed ntp
```
<img width="620" height="197" alt="Screenshot 2026-12-18 210420" src="https://github.com/user-attachments/assets/a68df6e0-5fa8-40e6-a1a8-fae7efcd47ea" />


No NTP service, so nothing to enumerate.

### Challenge 9 — FTP Banner

```bash
nc 192.168.56.106 21
```

```text
220 (vsFTPd 2.3.4)
```
<img width="277" height="77" alt="Screenshot 2026-12-18 204842" src="https://github.com/user-attachments/assets/25116d52-7917-4182-aaca-61874740c44d" />

The banner gives away the exact FTP daemon version, and `vsFTPd 2.3.4` is a known vulnerable release. Just seeing the banner doesn't prove exploitability, but it is a very useful lead.

### Challenge 10 — Anonymous FTP Login

Since anonymous FTP is common on lab targets, I tried logging in:

```text
220 (vsFTPd 2.3.4)
Name (192.168.56.106:najihah): anonymous
331 Please specify the password.
230 Login successful.
Remote system type is UNIX.
ftp> pwd
Remote directory: /
ftp> exit
221 Goodbye.
```
<img width="476" height="305" alt="Screenshot 2026-12-18 204850" src="https://github.com/user-attachments/assets/1dcef339-f4f1-4eb4-9dd2-b8ed8d588bf5" />

Anonymous login works and lands in `/`. The directory listing came back empty in this session, but the login itself confirms unauthenticated access is allowed.

---

## Section B — Intermediate Enumeration

### Challenge 11 — SMB NSE Enumeration

```bash
nmap -n --script smb-os-discovery,smb-enum-users -p445 192.168.56.106
```

```text
445/tcp open  microsoft-ds
Host script results:
| smb-os-discovery:
|   OS: Unix (Samba 3.0.20-Debian)
|   Computer name: metasploitable
|   Domain name: localdomain
|   FQDN: metasploitable.localdomain
|   System time: 2026-12-18T07:27:31-05:00
```
<img width="672" height="335" alt="Screenshot 2026-12-18 204914" src="https://github.com/user-attachments/assets/7ddf7f59-9c14-4498-be74-d54a7a3bc0fb" />

SMB itself is very chatty here: it leaks the Samba version (3.0.20-Debian, outdated), the computer name, the domain, the FQDN, and the system time. The `smb-enum-users` part didn't return a list in this run, so I relied on enum4linux for users.

### Challenge 12 — Enum4linux

```bash
enum4linux -a 192.168.56.106
```

Excerpt of the output:

```text
[+] Got domain/workgroup name: WORKGROUP
Looking up status of 192.168.56.106
    METASPLOITABLE  <00> -         B <ACTIVE>  Workstation Service
    METASPLOITABLE  <03> -         B <ACTIVE>  Messenger Service
    METASPLOITABLE  <20> -         B <ACTIVE>  File Server Service
    WORKGROUP       <00> - <GROUP> B <ACTIVE>  Domain/Workgroup Name
    WORKGROUP       <1d> -         B <ACTIVE>  Master Browser
...
S-1-5-21-...-1000 METASPLOITABLE\root (Local User)
S-1-5-21-...-1001 METASPLOITABLE\root (Domain Group)
S-1-5-21-...-1002 METASPLOITABLE\daemon (Local User)
...
No printers returned.
```
<img width="728" height="666" alt="Screenshot 2026-12-18 204950" src="https://github.com/user-attachments/assets/e8234334-7dd3-4efc-9f63-907ec10e5664" />
<img width="740" height="635" alt="Screenshot 2026-12-18 205003" src="https://github.com/user-attachments/assets/4f7b447e-ce85-43aa-b079-96370ec5d048" />

This was the richest source of user/group information. It gave the workgroup `WORKGROUP`, the host `METASPLOITABLE`, and a long list of local accounts (root, daemon, bin, sys, sync, games, man, lp, mail, news, uucp, proxy, kmem, dialout, fax, voice, cdrom). No shares or printers came back this time, which limits share-level enumeration — but the username list is gold for any follow-up credential work. The usernames line up with what SMTP VRFY told me.

### Challenge 13 — NFS Exports

```bash
showmount -e 192.168.56.106
```

```text
Export list for 192.168.56.106:
/ *
```
<img width="297" height="96" alt="Screenshot 2026-12-18 205010" src="https://github.com/user-attachments/assets/8179a790-35d7-48d5-8af6-6c6f0b327c05" />

The target exports `/` to `*`, meaning any host can try to mount its root filesystem. That is a serious misconfiguration. I didn't actually mount the share, so I can't confirm read/write permissions, but the export list alone proves it's exposed.

### Challenge 14 — SNMP NSE (Negative)

```bash
sudo nmap -n -sU -p161 --script=snmp-sysdescr 192.168.56.106
```

```text
161/udp closed snmp
```
<img width="562" height="191" alt="Screenshot 2026-12-18 210427" src="https://github.com/user-attachments/assets/d855b8df-91fd-4718-a629-4235aa4474ad" />

Same story as C4 - no SNMP agent.

### Challenge 16 - Version Detection

I ran:

```bash
nmap -n -sV 192.168.56.106 | tee c16.txt
```

Key results:

```text
21/tcp   vsftpd 2.3.4
22/tcp   OpenSSH 4.7p1 Debian 8ubuntu1
23/tcp   Linux telnetd
25/tcp   Postfix smtpd
53/tcp   ISC BIND 9.4.2
80/tcp   Apache httpd 2.2.8 ((Ubuntu) DAV/2)
111/tcp  rpcbind 2 (RPC #100000)
139/445  Samba smbd 3.X - 4.X (workgroup: WORKGROUP)
512/513/514  netkit-rsh rexecd / login / shell
1524/tcp Metasploitable root shell
2049/tcp nfs 2-4 (RPC #100003)
2121/tcp ProFTPD 1.3.1
3306/tcp MySQL 5.0.51a-3ubuntu5
5432/tcp PostgreSQL DB 8.3.0 - 8.3.7
5900/tcp VNC (protocol 3.3)
6000/tcp X11 (access denied)
6667/tcp UnrealIRCd
8009/tcp Apache Jserv (Protocol v1.3)
8180/tcp Apache Tomcat/Coyote JSP engine 1.1
Service Info: Hosts: metasploitable.localdomain, irc.Metasploitable.LAN;
OS: Unix, Linux; CPE: cpe:/o:linux:linux_kernel
```
<img width="733" height="616" alt="Screenshot 2026-12-18 204815" src="https://github.com/user-attachments/assets/23294f2c-5876-4a8c-a2f1-f64a27078562" />

This confirmed just how outdated everything is — vsFTPd 2.3.4, OpenSSH 4.7p1, BIND 9.4.2, Apache 2.2.8, MySQL 5.0, PostgreSQL 8.3, and so on. The CPE line also directly states the OS is the Linux kernel.

### Challenge 17 - OS Detection

```bash
sudo nmap -n -O 192.168.56.106
```
<img width="722" height="640" alt="Screenshot 2026-12-18 205114" src="https://github.com/user-attachments/assets/3612d2a2-d5af-4c35-969d-10708f8bdd51" />

Nmap returned MAC `08:00:27:34:90:62` and a TCP/IP fingerprint, but no exact OS match. That's common on virtual machines because the NIC is virtualised. Still, the fingerprint (TTL/window/options) and the CPE from C16 point firmly to Linux.

### Challenge 18 - Finger Enumeration (Negative)

```bash
sudo nmap -n -p79 192.168.56.106
```

```text
79/tcp closed finger
```
<img width="613" height="198" alt="Screenshot 2026-12-18 210433" src="https://github.com/user-attachments/assets/a29e561d-af06-43b4-a6e9-832d8e37cca6" />

No finger daemon.

### Challenge 19 — RPC Info

```bash
rpcinfo -p 192.168.56.106
```
<img width="655" height="422" alt="Screenshot 2026-12-18 205014" src="https://github.com/user-attachments/assets/8e54bae9-b2d6-4a02-9e45-72e2559fa427" />

The output lists the RPC programs and their ports: `portmapper` on 111, `status`, `nfs` on 2049, `nlockmgr`, and `mountd` across several TCP/UDP ports. This backs up what `showmount` found  the NFS stack is definitely running. `rpcinfo` only lists registered RPC programs, it doesn't say anything about their access controls.

---

## Section C — Advanced Enumeration

### Challenge 23 — DNS Cache Snooping

I used a non-recursive query against the target's resolver:

```bash
dig example.com @192.168.56.106 +norecurse
```

```text
;; flags: qr ra; QUERY: 1, ANSWER: 0, AUTHORITY: 13, ADDITIONAL: 1
;; AUTHORITY SECTION: (root NS records: L.ROOT-SERVERS.NET, A.ROOT-SERVERS.NET, etc.)
;; SERVER: 192.168.56.106#53 (UDP)
```
<img width="688" height="562" alt="Screenshot 2026-12-18 205122" src="https://github.com/user-attachments/assets/395ddceb-cea6-42c7-bf78-733f5f509c3e" />

The key detail is `ANSWER: 0` - the resolver did not have `example.com` cached, so it returned only root authority records. The snooping logic is: with `+norecurse`, a cached record would come back with `ANSWER > 0`, an empty answer means it wasn't cached. In this case I didn't observe a positive cached answer, so I've noted this as a partial/negative result.

### Challenge 24 — Wireshark OS Detection

I started a capture on `eth0` and ran `nmap -n -sS -p21 192.168.56.106` while it was running. Then I stopped the capture and applied:

```text
tcp.flags.syn==1 && tcp.flags.ack==1
```
<img width="757" height="363" alt="Screenshot 2026-12-18 215136" src="https://github.com/user-attachments/assets/e47ccd0a-2add-4058-bd92-7ef4dfc8c772" />

<img width="1768" height="888" alt="Screenshot 2026-12-18 213255" src="https://github.com/user-attachments/assets/c6584a3c-737d-40c8-bf10-d79e88f2c76a" />

Packet 48 was the SYN-ACK I wanted: `192.168.56.106 → 192.168.56.105`, `21 → 47017 [SYN, ACK]`, `Win=5840`, `MSS=1460`.

Expanding the packet details showed:
- **Internet Protocol → Time to Live: 64**
- **Transmission Control Protocol → Window size value: 5840**

TTL=64 plus Win=5840 is the classic Linux 2.6 signature. Window scaling can change the advertised window these days, so TTL is the more reliable field, but both point the same way. This supports the earlier TTL ping result from C5.

### Challenge 25 — IKE Scan VPN Fingerprinting (Negative)

I tried:

```bash
sudo ike-scan 192.168.56.106
```

and got:

```text
WARNING: gethostbyname failed for "192.168.56.106" - target ignored: Success
ERROR: No hosts to process.
```
<img width="672" height="83" alt="Screenshot 2026-12-18 214526" src="https://github.com/user-attachments/assets/7fc2e11f-12a9-4c64-b2fd-de3791494729" />

This looks like a known resolver bug in ike-scan 1.9 on this Kali build — it fails on reverse DNS even for a plain IP. As a fallback I checked the IKE ports directly:

```bash
sudo nmap -sU -p500,4500 192.168.56.106
```

```text
500/udp   closed   isakmp
4500/udp  closed   isakmp-nat-t
```
<img width="621" height="202" alt="Screenshot 2026-12-18 214542" src="https://github.com/user-attachments/assets/3f6d6a95-6894-4200-bfe7-fe5c2da1007a" />

Both IKE ports are closed, so there is no IPsec/VPN service to fingerprint. Recorded as a negative finding.

### Challenge 27 — IPv6 Discovery

Using the IPv6 address from the Metasploitable `ifconfig` earlier:

```bash
sudo nmap -6 -n -O fe80::a00:27ff:fe34:9062%eth0
```

```text
Host is up (0.0079s latency).
Not shown: 996 closed tcp ports (reset)
PORT     STATE SERVICE
22/tcp   open  ssh
53/tcp   open  domain
2121/tcp open  ccproxy-ftp
5432/tcp open  postgresql
MAC Address: 08:00:27:34:90:62 (Oracle VirtualBox virtual NIC)
No OS matches for host
Network Distance: 1 hop
```
<img width="706" height="666" alt="Screenshot 2026-12-18 215006" src="https://github.com/user-attachments/assets/8bbd99a5-5894-4e3d-aa09-483f30cd5518" />

The target responds over IPv6 link-local and exposes four TCP services - SSH, DNS, FTP (2121), and PostgreSQL. That is a much smaller set than over IPv4, which suggests several daemons are only bound to IPv4. The EUI-64 address decodes to the same MAC we've seen all along, and OS matching over link-local IPv6 didn't return a match, but the earlier IPv4 evidence already covers that.

### Challenge 29 — SMTP Enumeration via Nmap

```bash
nmap -n -p25 --script=smtp-enum-users,smtp-open-relay 192.168.56.106
```

```text
smtp-enum-users: Method RCPT returned an unhandled status code.
smtp-open-relay: Server doesn't seem to be an open relay, all tests failed.
```
<img width="703" height="367" alt="Screenshot 2026-12-18 205129" src="https://github.com/user-attachments/assets/14a4e42c-fff6-4857-bc01-d0c5b27d04ee" />

The server is not an open relay, which is good. The RCPT-based user enumeration didn't produce a clean result here, the server returned an unhandled status code, but my manual VRFY test in C7 did confirm `root` and `msfadmin`, so user enumeration was still successful overall.


## Limitations

Although the enumeration activities were successfully performed, there were several limitations during the experiment:

1. **Limited Port Scanning:** The initial Nmap scan only checked the 100 most common ports, meaning some open ports might not have been detected.

2. **OS Detection Accuracy:** Nmap could not identify the exact operating system of the target machine. Therefore, other methods such as TTL analysis, service banners and Wireshark were used to support the OS identification.

3. **Unavailable Services:** Some services, including SNMP, LDAP, NTP and Finger, were unavailable or did not respond during testing. This limited the information that could be collected from those services.

4. **Tool Compatibility Issues:** The IKE scanning tool encountered an error during execution. As an alternative, Nmap was used to check whether the related ports were open or closed.

5. **Limited Verification:** The NFS enumeration revealed an exposed root directory, but the share was not mounted. Therefore, its actual access permissions could not be verified.

6. **Limited Testing Environment:** The experiment was conducted using a single Metasploitable 2 virtual machine in a controlled VirtualBox network. The findings may differ in other network environments or real-world systems.

Despite these limitations, the experiment provided useful information about the target machine, its available services and potential security weaknesses.

---
