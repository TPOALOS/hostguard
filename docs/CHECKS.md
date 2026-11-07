# Check reference

Generated from the code by `scripts/gen_checks_doc.py`. Every check is read-only.

## SSH (15)

| ID | Severity | Platforms | Check |
|---|---|---|---|
| `HG-SSH-001` | HIGH | linux/darwin | SSH root login is not allowed with a password |
| `HG-SSH-002` | MEDIUM | linux/darwin | SSH password authentication is disabled |
| `HG-SSH-003` | HIGH | linux/darwin | SSH forbids empty passwords |
| `HG-SSH-004` | HIGH | linux/darwin | Only SSH protocol 2 is accepted |
| `HG-SSH-005` | LOW | linux/darwin | SSH X11 forwarding is off |
| `HG-SSH-006` | LOW | linux/darwin | SSH limits authentication attempts per connection |
| `HG-SSH-007` | LOW | linux/darwin | SSH login grace time is short |
| `HG-SSH-008` | MEDIUM | linux/darwin | SSH does not honour user-supplied environment |
| `HG-SSH-009` | MEDIUM | linux/darwin | SSH has no weak ciphers, MACs or key exchanges configured |
| `HG-SSH-010` | LOW | linux/darwin | SSH drops idle sessions |
| `HG-SSH-011` | MEDIUM | linux/darwin | SSH host-based authentication is off |
| `HG-SSH-012` | LOW | linux/darwin | SSH does not run with LogLevel QUIET |
| `HG-SSH-013` | LOW | linux/darwin | SSH does not forward gateway ports or tunnels |
| `HG-SSH-014` | HIGH | linux/darwin | sshd_config is owned by root and not writable by others |
| `HG-SSH-015` | HIGH | linux/darwin | SSH host private keys are readable only by root |

## Accounts (9)

| ID | Severity | Platforms | Check |
|---|---|---|---|
| `HG-ACC-001` | HIGH | linux/darwin | Only root has UID 0 |
| `HG-ACC-002` | HIGH | linux | No account has an empty password |
| `HG-ACC-003` | MEDIUM | linux | System accounts cannot log in interactively |
| `HG-ACC-004` | LOW | linux | Passwords expire within a year |
| `HG-ACC-005` | LOW | linux | Minimum password length is at least 8 |
| `HG-ACC-006` | LOW | linux | Default umask blocks group/other write access |
| `HG-ACC-007` | MEDIUM | linux/darwin | sudo does not grant passwordless access broadly |
| `HG-ACC-008` | LOW | linux | No duplicate user names or UIDs |
| `HG-ACC-009` | HIGH | linux/darwin | No .rhosts or hosts.equiv trust files |

## Files (12)

| ID | Severity | Platforms | Check |
|---|---|---|---|
| `HG-FIL-001` | HIGH | linux/darwin | /etc/passwd is not writable by others |
| `HG-FIL-002` | HIGH | linux | /etc/shadow is not readable by ordinary users |
| `HG-FIL-003` | MEDIUM | linux | /etc/group is not writable by others |
| `HG-FIL-004` | MEDIUM | linux | /etc/gshadow is not readable by ordinary users |
| `HG-FIL-005` | HIGH | linux/darwin | /etc/sudoers is read-only and owned by root |
| `HG-FIL-006` | MEDIUM | linux | /etc/crontab is restricted to root |
| `HG-FIL-007` | LOW | linux | Boot loader configuration is restricted |
| `HG-FIL-008` | HIGH | linux/darwin | No world-writable files in /etc |
| `HG-FIL-009` | HIGH | linux/darwin | /tmp and /var/tmp have the sticky bit |
| `HG-FIL-010` | HIGH | linux/darwin | No world-writable directories in PATH |
| `HG-FIL-011` | MEDIUM | linux | Home directories are not open to other users |
| `HG-FIL-012` | HIGH | linux/darwin | SSH private keys in home directories are private |

## Network (11)

| ID | Severity | Platforms | Check |
|---|---|---|---|
| `HG-NET-001` | MEDIUM | linux | ICMP redirects are not accepted |
| `HG-NET-002` | LOW | linux | ICMP redirects are not sent |
| `HG-NET-003` | MEDIUM | linux | Source-routed packets are refused |
| `HG-NET-004` | MEDIUM | linux | TCP SYN cookies are enabled |
| `HG-NET-005` | LOW | linux | Reverse-path filtering is on |
| `HG-NET-006` | LOW | linux | Broadcast pings are ignored |
| `HG-NET-007` | LOW | linux | Impossible-source packets are logged |
| `HG-NET-008` | LOW | linux | IP forwarding is off |
| `HG-NET-009` | HIGH | linux/darwin | No insecure or unauthenticated services listen on the network |
| `HG-NET-010` | MEDIUM | linux/darwin | Databases and file-sharing services are not exposed broadly |
| `HG-NET-011` | MEDIUM | linux | A host firewall is active |

## Kernel (10)

| ID | Severity | Platforms | Check |
|---|---|---|---|
| `HG-KRN-001` | HIGH | linux | Address space layout randomization is fully enabled |
| `HG-KRN-002` | MEDIUM | linux | Kernel pointers are hidden from users |
| `HG-KRN-003` | LOW | linux | dmesg is restricted to privileged users |
| `HG-KRN-004` | MEDIUM | linux | Processes cannot ptrace unrelated processes |
| `HG-KRN-005` | MEDIUM | linux | Hard-link protection is on |
| `HG-KRN-006` | MEDIUM | linux | Symlink protection is on |
| `HG-KRN-007` | MEDIUM | linux | Privileged programs do not dump core |
| `HG-KRN-008` | LOW | linux | Unprivileged BPF is disabled |
| `HG-KRN-009` | LOW | linux | The magic SysRq key is disabled |
| `HG-KRN-010` | HIGH | linux | CPU vulnerability mitigations are not disabled |

## Services (3)

| ID | Severity | Platforms | Check |
|---|---|---|---|
| `HG-SVC-001` | HIGH | linux | No legacy remote-access or file-transfer services are enabled |
| `HG-SVC-002` | LOW | linux | Unneeded network services are not enabled |
| `HG-SVC-003` | MEDIUM | linux | inetd/xinetd super-servers have no active services |

## Updates (1)

| ID | Severity | Platforms | Check |
|---|---|---|---|
| `HG-UPD-001` | MEDIUM | linux | Automatic security updates are configured |

## Logging (4)

| ID | Severity | Platforms | Check |
|---|---|---|---|
| `HG-LOG-001` | LOW | linux | Time synchronisation is configured |
| `HG-LOG-002` | LOW | linux | System logs are kept on disk |
| `HG-LOG-003` | LOW | linux | The audit daemon is installed |
| `HG-LOG-004` | LOW | linux | Core dumps are restricted |

## macOS (11)

| ID | Severity | Platforms | Check |
|---|---|---|---|
| `HG-MAC-001` | HIGH | darwin | FileVault disk encryption is on |
| `HG-MAC-002` | HIGH | darwin | System Integrity Protection is enabled |
| `HG-MAC-003` | MEDIUM | darwin | Gatekeeper is enabled |
| `HG-MAC-004` | MEDIUM | darwin | The application firewall is on |
| `HG-MAC-005` | LOW | darwin | Firewall stealth mode is on |
| `HG-MAC-006` | MEDIUM | darwin | macOS checks for software updates automatically |
| `HG-MAC-007` | MEDIUM | darwin | Security updates install automatically |
| `HG-MAC-008` | MEDIUM | darwin | The guest account is disabled |
| `HG-MAC-009` | HIGH | darwin | Automatic login is disabled |
| `HG-MAC-010` | MEDIUM | darwin | A password is required after the screen saver or sleep |
| `HG-MAC-011` | LOW | darwin | The screen locks within 5 seconds of the screen saver |
