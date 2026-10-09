# Jangow: 1.0.1

* **Difficulty:** Easy
* **OS:** Linux (Ubuntu 16.04.1, kernel 4.4.0-31-generic)
* **Platform:** Vulnhub
* **Download:** https://download.vulnhub.com/jangow/jangow-01-1.0.1.ova

---

## 1. Machine Overview

Jangow 1.0.1 exposes only FTP and HTTP. The web root hosts a static Bootstrap
"Grayscale" theme with one dynamic endpoint, `busque.php?buscar=`, that passes
its `buscar` parameter straight into a shell command with no sanitization —
not SQL injection, direct OS command execution. That RCE (as `www-data`) is
enough to read the PHP source of a second file, `wordpress/config.php`, which
contains a plaintext MySQL password. That password is reused for the local
system account `jangow01`, exposed over FTP (there is no SSH). From there the
intended path is a kernel privilege escalation: the box ships Ubuntu
16.04/kernel 4.4.0-31, vulnerable to **DirtyCOW (CVE-2016-5195)**.

**Attack chain summary:**

```
nmap (21/ftp, 80/http only, everything else filtered)
  -> directory listing on / -> /site/ (Grayscale Bootstrap theme)
  -> busque.php?buscar=<cmd>  -> direct OS command injection (RCE as www-data)
  -> cat wordpress/config.php (via RCE) -> plaintext MySQL creds: desafio02:abygurl69
  -> password reused for system account jangow01 -> FTP login (jangow01:abygurl69)
  -> kernel 4.4.0-31-generic -> vulnerable to DirtyCOW (CVE-2016-5195)
  -> upload + compile + run dirtycow PoC via FTP + RCE
  -> (unresolved on this run: see "Privilege escalation" below)
```

---

## 2. Recon

```
nmap -sT -sV -p- -T4 192.168.56.118
```

Only two ports open, everything else filtered (firewalled, not a port-knock
setup — checked and ruled out):

```
PORT   STATE SERVICE VERSION
21/tcp open  ftp     vsftpd 3.0.3
80/tcp open  http    Apache httpd 2.4.18 (Ubuntu)
```

Anonymous FTP login is refused. HTTP has directory indexing enabled at `/`,
revealing a single folder:

```
http://<target>/site/
```

which serves a static "Grayscale" Bootstrap theme (StartBootstrap, dated
2021-06-03). The nav bar has a "Buscar" (search) link to `busque.php?buscar=`.

A `gobuster`/`dirb` pass over `/site/` and `/site/wordpress/` turns up a
`wordpress/` folder (not an actual WordPress install — same static
`index.html`, just a decoy name) containing `config.php`.

## 3. Initial foothold — command injection in `busque.php`

Every "normal" payload against `buscar` (SQLi strings, array injection,
different HTTP methods, different parameter names, a Referer header) returns
exactly one byte (`\n`), which initially looks like a dead/decoy script.
It isn't: the parameter is passed **directly to a shell**, no quoting, no
filtering, so a bare command works instead of a SQL/XSS-style payload:

```
GET /site/busque.php?buscar=id
-> uid=33(www-data) gid=33(www-data) groups=33(www-data)

GET /site/busque.php?buscar=whoami
-> www-data
```

This is a straightforward OS command injection, not SQL injection — the
`buscar` link name and the presence of `wordpress/config.php` nearby are red
herrings pointing at a database vector that doesn't exist.

## 4. Credential harvesting

Requesting `wordpress/config.php` directly over HTTP just executes it and
leaks a MySQL connection error with a username:

```
Connection failed: Access denied for user 'desafio02'@'localhost' (using password: YES)
```

That alone isn't enough (no password, and MySQL isn't exposed outside
`localhost`). Reading the **source** of the file through the command
injection instead of executing it gives the plaintext credentials:

```
buscar=cat /var/www/html/site/wordpress/config.php

<?php
$servername = "localhost";
$database = "desafio02";
$username = "desafio02";
$password = "abygurl69";
$conn = mysqli_connect($servername, $username, $password, $database);
...
```

`/etc/passwd` shows a local account whose GECOS field matches the DB
username:

```
jangow01:x:1000:1000:desafio02,,,:/home/jangow01:/bin/bash
```

The database password is reused for this system account. FTP confirms it
(there's no SSH to brute/log into):

```
USER jangow01
PASS abygurl69
230 Login successful.
```

**Credentials found on this box:**

| Service               | User      | Password   |
|------------------------|-----------|------------|
| MySQL (local only)     | desafio02 | abygurl69  |
| FTP / system (jangow01)| jangow01  | abygurl69  |

`/home/jangow01/user.txt` is readable at this point (either via FTP or via
the `www-data` RCE, since it's group-readable):

```
d41d8cd98f00b204e9800998ecf8427e
```

## 5. Privilege escalation attempt — DirtyCOW (CVE-2016-5195)

`uname -a` via the RCE confirms the kernel:

```
Linux jangow01 4.4.0-31-generic #50-Ubuntu SMP Wed Jul 13 00:07:12 UTC 2016 x86_64
```

That's in range for DirtyCOW. The standard PoC
([firefart/dirtycow](https://github.com/firefart/dirtycow)) backs up
`/etc/passwd`, races a `madvise(MADV_DONTNEED)` thread against a
`ptrace(PTRACE_POKETEXT)` write loop to land a write through a read-only
mapping, and appends a new `uid=0` user with a password you supply.

Plan: upload `dirty.c` over FTP, compile and run it through the `www-data`
RCE (`gcc -pthread dirty.c -o dirty -lcrypt`, then `./dirty <password>`).

**This is where the run actually went sideways, and it's worth recording
honestly instead of pretending it was clean:**

- Running the **unmodified** PoC (`madvise` loop: 200,000,000 iterations;
  `ptrace` loop: ~100,000,000 `PTRACE_POKETEXT` calls) as a synchronous HTTP
  request through the RCE pegged the target's CPU hard enough that the VM
  stopped answering on **both** ports (80 and 21) — not just a slow response,
  a full hang requiring a manual VirtualBox restart. This happened on the
  first attempt and recurred on a second attempt run detached with
  `nohup ... & disown` (detaching from the HTTP request doesn't help — the
  box itself, not the Apache worker, is what gets saturated).
- After restarting, the `madvise` loop alone was cut from 200,000,000 to
  3,000,000 iterations, leaving the `ptrace` loop untouched. This still
  crashed the VM — the real bottleneck turned out to be the `ptrace` loop
  (`(10000/l) * l * 10000` ≈ 100,000,000 `PTRACE_POKETEXT` syscalls
  regardless of the line length `l`), not `madvise`.
- Reducing both loops together (`madvise` → 3,000,000, `ptrace` inner/outer
  constants `10000` → `300`, ≈ 83,000 total pokes) ran **without** crashing
  the VM, but the race never won: no `toor` user appeared in `/etc/passwd`.
- Raising it one notch (`madvise` → 15,000,000, `ptrace` constants `300` →
  `2000`, ≈ 3,900,000 total pokes) **crashed the VM again**.

So on this particular (resource-constrained) VM instance, this PoC's
reliable-success window and its crash-the-box window are close enough
together that no iteration count tried so far lands safely inside the
former — it's either too weak to win the race or heavy enough to lock up the
box. Root was **not** obtained via DirtyCOW on this run. Each crash required
a manual restart (DirtyCOW races are a known way to wedge a lightly
resourced VM — this isn't a surprising outcome, just one worth stating
plainly rather than glossing over).

A secondary, kernel-safe privesc lead was found and ruled out instead of
pursued further under pressure to avoid more crashes: `jangow01`'s
`.bash_history` shows `sudo su`, `ls /script`, `cd /script`, `./backup` — and
`/home/jangow01/.sudo_as_admin_successful` (the marker Ubuntu creates after a
user's first successful `sudo`) confirms `jangow01` has used `sudo` before.
`/script/backup` is a world-executable, `root`-owned binary — actually a
bash script compiled with `shc` (confirmed via the `key_with_file` symbol
and decrypted straight from the running binary with
`strace -f -s 9999 -e trace=execve /script/backup`):

```bash
#!/bin/bash
cat /var/backups/backup.txt
```

`/var/backups` is `root:root`, mode `755` — not writable by `www-data`, so
there's no symlink-swap to read `/etc/shadow` through it from this access
level, and confirming the exact `sudoers` rule (and whether it's actually
exploitable) needs an interactive session as `jangow01`, which isn't
reachable remotely on this box (no SSH). This is the most promising lead for
finishing the box without touching the kernel, but it needs local/console
access as `jangow01` to take further — noted here for anyone continuing this
box rather than claimed as solved.

## 6. Status

- **Initial access:** `www-data` via OS command injection — confirmed.
- **Lateral credential reuse:** MySQL → system account `jangow01` via FTP —
  confirmed.
- **`user.txt`:** retrieved — `d41d8cd98f00b204e9800998ecf8427e`.
- **Root / `proof.txt`:** not obtained on this run. DirtyCOW repeatedly
  crashed the target VM before winning the race; the `sudo` + `/script/backup`
  lead looks more promising but requires an interactive `jangow01` session
  to confirm.

## 7. Tools used

`nmap`, `gobuster`, `dirb`, `nikto`, `hydra`, `stegseek` (ruled out —
no steganography on this box), `curl`, `ftp`, `gcc`, `strace`.
