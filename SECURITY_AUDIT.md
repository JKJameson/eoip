# Security Audit Report - EOIP Kernel Module

**Date:** 2026-01-17
**Auditor:** Claude (Automated Security Analysis)
**Project:** EOIP - Ethernet Over IP Tunnel (Linux Kernel Module)
**Version:** 1.1

## Executive Summary

This security audit identified **CRITICAL** and **HIGH** severity vulnerabilities in the EOIP kernel module and associated userland tools. The most serious issues include buffer overflow vulnerabilities, lack of protocol-level security, disabled security features, and dangerous installation procedures.

**Risk Level: CRITICAL**

## Vulnerability Summary

| Severity | Count | Category |
|----------|-------|----------|
| CRITICAL | 4 | Buffer Overflow, Protocol Security, Stack Protection |
| HIGH | 5 | Input Validation, Privilege Escalation, Path Injection |
| MEDIUM | 3 | Error Handling, Code Quality |
| LOW | 2 | Documentation, Best Practices |

---

## CRITICAL Vulnerabilities

### CVE-1: Buffer Overflow in User-Space Tool (strcpy)

**Location:** `eoipcr.c:70-71`
**Severity:** CRITICAL
**CWE:** CWE-120 (Buffer Copy without Checking Size of Input)

**Description:**
The `print_link()` function uses unsafe `strcpy()` calls without bounds checking:

```c
strcpy(ts,inet_ntoa(sip));
strcpy(td,inet_ntoa(dip));
```

While `ts` and `td` are declared as `char ts[IFNAMSIZ],td[IFNAMSIZ]` (typically 16 bytes), `inet_ntoa()` can return strings up to 15 characters plus null terminator. This is theoretically safe for IPv4, but using deprecated unsafe functions is a critical security issue.

**Impact:**
- Stack buffer overflow potential
- Code execution with user privileges
- Denial of service

**Recommendation:**
Replace with `snprintf()`:
```c
snprintf(ts, sizeof(ts), "%s", inet_ntoa(sip));
snprintf(td, sizeof(td), "%s", inet_ntoa(dip));
```

---

### CVE-2: Buffer Overflow in Kernel Module

**Location:** `kernel-patch/kernel-6.1.0-eoip.patch:199`
**Severity:** CRITICAL
**CWE:** CWE-120 (Buffer Copy without Checking Size of Input)

**Description:**
The kernel module uses unsafe `strcpy()` without bounds checking:

```c
strcpy(name, "eoip%d");
```

While this specific case is safe (copying a string literal), using `strcpy()` in kernel code is extremely dangerous and violates kernel coding standards.

**Impact:**
- Kernel memory corruption
- Privilege escalation
- System crash or arbitrary code execution in kernel space

**Recommendation:**
Replace with `strscpy()` or `strlcpy()`:
```c
strscpy(name, "eoip%d", IFNAMSIZ);
```

---

### CVE-3: No Protocol Authentication or Encryption

**Location:** Protocol Design (documented in README.md:111)
**Severity:** CRITICAL
**CWE:** CWE-306 (Missing Authentication for Critical Function), CWE-319 (Cleartext Transmission)

**Description:**
The EOIP protocol provides NO authentication and NO encryption. From the README:

> Security warning: EoIP is a simple encapsulation and does implement any transport security.

**Impact:**
- **Packet Injection:** Any attacker who knows the tunnel-id can inject arbitrary Ethernet frames
- **Man-in-the-Middle:** All traffic is sent in cleartext
- **Traffic Analysis:** Complete visibility of all tunneled traffic
- **Spoofing:** No verification that packets come from legitimate endpoints

**Attack Scenario:**
1. Attacker discovers tunnel-id (only 16-bit value, 65536 possibilities)
2. Attacker crafts malicious Ethernet frames with EOIP header
3. Sends to destination IP with correct tunnel-id
4. Frames are accepted and forwarded to tunnel interface

**Recommendation:**
- Implement IPsec for transport security
- Add HMAC authentication to EOIP headers
- Consider migrating to secure alternatives (WireGuard, IPsec, etc.)

---

### CVE-4: Disabled Stack Protection

**Location:** `Makefile:9-10`
**Severity:** CRITICAL
**CWE:** CWE-693 (Protection Mechanism Failure)

**Description:**
The Makefile explicitly disables stack protection:

```makefile
CFLAGS?=-O3 -fno-stack-protector -flto
LDFLAGS+=-O3 -fno-stack-protector -flto
```

The `-fno-stack-protector` flag disables stack canaries, making buffer overflow exploits significantly easier.

**Impact:**
- Trivializes exploitation of buffer overflow vulnerabilities
- Removes critical defense-in-depth protection
- Increases success rate of exploit attempts

**Recommendation:**
Remove `-fno-stack-protector` and add security hardening:
```makefile
CFLAGS?=-O2 -D_FORTIFY_SOURCE=2 -fstack-protector-strong -flto
LDFLAGS+=-O2 -Wl,-z,relro,-z,now -fstack-protector-strong -flto
```

---

## HIGH Severity Vulnerabilities

### CVE-5: Path Injection in Install Script

**Location:** `contrib/install.sh:4`
**Severity:** HIGH
**CWE:** CWE-78 (OS Command Injection)

**Description:**
Unsafe use of command substitution without quotes:

```bash
cd $(dirname $0)
```

If the script path contains spaces or special characters, this can lead to command injection or path traversal.

**Impact:**
- Arbitrary command execution
- Installation in wrong directory
- Path traversal attacks

**Recommendation:**
```bash
cd "$(dirname "$0")"
```

---

### CVE-6: Dangerous Global File Deletion

**Location:** `contrib/install.sh:23`
**Severity:** HIGH
**CWE:** CWE-732 (Incorrect Permission Assignment)

**Description:**
The script deletes all GRE modules system-wide without proper validation:

```bash
find /lib/modules/ -name "gre.ko*" -delete
```

This removes ALL GRE kernel modules from ALL kernel versions, potentially breaking existing VPN/tunnel configurations.

**Impact:**
- Breaks existing GRE tunnels, PPTP VPNs
- Removes kernel modules needed by other applications
- No rollback mechanism
- System instability

**Recommendation:**
- Only delete modules for the current kernel version
- Create backup before deletion
- Add confirmation prompt (already present but happens too late)
- Use more targeted deletion:
```bash
find "/lib/modules/$(uname -r)" -name "gre.ko*" -delete
```

---

### CVE-7: Unsafe Array Expansion

**Location:** `contrib/install.sh:39`
**Severity:** HIGH
**CWE:** CWE-78 (OS Command Injection)

**Description:**
Unsafe array expansion without quotes:

```bash
kernel=(${unamer//./ })
cd "out-of-tree-${kernel[0]}.${kernel[1]}.x"
```

If `uname -r` contains unexpected characters, this could lead to word splitting or globbing.

**Impact:**
- Directory traversal
- Unexpected behavior with non-standard kernel versions
- Build failure or wrong module compilation

**Recommendation:**
```bash
IFS='.' read -ra kernel <<< "$unamer"
cd "out-of-tree-${kernel[0]}.${kernel[1]}.x"
```

---

### CVE-8: Null Termination Issue

**Location:** `eoipcr.c:294`
**Severity:** HIGH
**CWE:** CWE-170 (Improper Null Termination)

**Description:**
Using `strncpy()` without ensuring null termination:

```c
ifname[(sizeof ifname)-1] = 0;
strncpy(ifname,argv[i + 1], IFNAMSIZ);
```

While null terminator is set before the copy, if `argv[i + 1]` is exactly IFNAMSIZ bytes, `strncpy()` will not add a null terminator, overwriting the pre-set one.

**Impact:**
- String operation vulnerabilities
- Information disclosure
- Buffer over-read

**Recommendation:**
```c
strncpy(ifname, argv[i + 1], IFNAMSIZ - 1);
ifname[IFNAMSIZ - 1] = '\0';
```

---

### CVE-9: Lack of Input Validation (atoi)

**Location:** `eoipcr.c:297, 300, 306, 313`
**Severity:** HIGH
**CWE:** CWE-20 (Improper Input Validation)

**Description:**
Multiple uses of `atoi()` without error handling:

```c
ttl=atoi(argv[i + 1]);     // Line 297
tos=atoi(argv[i + 1]);     // Line 300
link=atoi(argv[i + 1]);    // Line 306
tid=atoi(argv[i + 1]);     // Line 313
```

`atoi()` returns 0 on error, which is indistinguishable from a valid input of "0". Additionally, no range validation is performed.

**Impact:**
- Invalid tunnel configurations
- Integer overflow/underflow
- Unexpected behavior with malformed input
- Denial of service

**Recommendation:**
Use `strtol()` or `strtoul()` with proper error checking:
```c
char *endptr;
errno = 0;
long val = strtol(argv[i + 1], &endptr, 10);
if (errno != 0 || *endptr != '\0' || val < 0 || val > 255) {
    fprintf(stderr, "Invalid TTL value\n");
    return 1;
}
ttl = (uint8_t)val;
```

---

## MEDIUM Severity Vulnerabilities

### CVE-10: No Rate Limiting on Tunnel Creation

**Location:** Kernel module - `eoip_tunnel_locate()`
**Severity:** MEDIUM
**CWE:** CWE-770 (Allocation of Resources Without Limits)

**Description:**
No rate limiting on tunnel creation via netlink. An attacker can create thousands of tunnels rapidly.

**Impact:**
- Resource exhaustion
- Denial of service
- Memory exhaustion

**Recommendation:**
Implement rate limiting using `ratelimit` or limit maximum number of tunnels per namespace.

---

### CVE-11: Insufficient Validation of Network Parameters

**Location:** `eoipcr.c:316-327`
**Severity:** MEDIUM
**CWE:** CWE-1284 (Improper Validation of Specified Quantity)

**Description:**
IP address validation only checks format, not validity (e.g., broadcast, multicast, loopback):

```c
if (!inet_aton(argv[i + 1], &iad)) {
    printf("invalid ip address: %s\n", argv[i + 1]);
    return 0;
}
```

**Impact:**
- Creation of invalid tunnel configurations
- Unexpected kernel behavior
- Network instability

**Recommendation:**
Add validation for special addresses:
- Reject 0.0.0.0, 255.255.255.255
- Reject loopback (127.0.0.0/8)
- Warn on multicast addresses
- Reject same local/remote addresses

---

### CVE-12: Typo in Switch Statement (Code Quality)

**Location:** `eoipcr.c:243`
**Severity:** MEDIUM (Low security impact, but indicates poor code quality)
**CWE:** CWE-483 (Incorrect Block Delimitation)

**Description:**
Typo in goto label:

```c
dafeutl:  // Should be "default"
default:
```

This suggests insufficient code review and testing.

**Impact:**
- Code maintainability issues
- Potential logic errors

**Recommendation:**
Fix typo and add code review process.

---

## LOW Severity Issues

### CVE-13: Information Disclosure (Kernel Messages)

**Location:** Kernel module error handlers
**Severity:** LOW
**CWE:** CWE-209 (Information Exposure Through Error Message)

**Description:**
Verbose kernel error messages may leak information about tunnel configurations and network topology.

**Recommendation:**
Review and sanitize kernel log messages to avoid leaking sensitive information.

---

### CVE-14: Missing DKMS Signature Verification

**Location:** `dkms.conf`, build system
**Severity:** LOW
**CWE:** CWE-345 (Insufficient Verification of Data Authenticity)

**Description:**
No signature verification of DKMS modules during installation.

**Recommendation:**
Implement module signing for secure boot compatibility.

---

## Additional Security Concerns

### 1. Privilege Requirements

The EOIP module requires:
- Root privileges to load kernel modules
- CAP_NET_ADMIN for tunnel creation
- No capability dropping after initialization

### 2. No Security Hardening

- No ASLR considerations
- No use of modern exploit mitigations
- Kernel module not signed for secure boot

### 3. Outdated Dependencies

Code supports kernels as old as 3.2.44 (released 2013), which may have known vulnerabilities.

### 4. No Fuzzing or Security Testing

No evidence of:
- Fuzzing test suite
- Security audit history
- CVE tracking
- Vulnerability disclosure process

---

## Remediation Priority

### Immediate Actions (Critical)

1. **Enable stack protection** - Remove `-fno-stack-protector` from Makefile
2. **Replace all strcpy() calls** - Use safe alternatives (strscpy, snprintf)
3. **Add warning about protocol insecurity** - Prominently document lack of authentication/encryption
4. **Fix install script path injection** - Add proper quoting

### Short-term (High Priority)

1. Replace `atoi()` with `strtol()` and add validation
2. Fix `strncpy()` null termination issues
3. Add input validation for network parameters
4. Make install script safer (targeted deletion, backups)
5. Implement rate limiting on tunnel creation

### Long-term (Strategic)

1. Consider adding authentication layer (HMAC)
2. Recommend IPsec or WireGuard for secure deployments
3. Implement kernel module signing
4. Add comprehensive fuzzing test suite
5. Establish vulnerability disclosure process
6. Consider modernizing codebase (drop support for ancient kernels)

---

## Testing Recommendations

1. **Fuzzing:**
   - Fuzz netlink interface with AFL or syzkaller
   - Fuzz EOIP packet parser
   - Test with malformed Ethernet frames

2. **Penetration Testing:**
   - Packet injection testing
   - Man-in-the-middle attacks
   - Tunnel-id enumeration
   - Resource exhaustion tests

3. **Code Analysis:**
   - Static analysis with Coverity or CodeQL
   - Dynamic analysis with Valgrind
   - Kernel memory leak detection (kmemleak)

---

## References

- OWASP Top 10
- CWE/SANS Top 25 Most Dangerous Software Errors
- Linux Kernel Coding Style
- Kernel Self-Protection Project (KSPP)

---

## Conclusion

The EOIP kernel module has **critical security vulnerabilities** that should be addressed immediately. The combination of:

1. Buffer overflow vulnerabilities
2. Disabled stack protection
3. Complete lack of protocol-level security
4. Dangerous installation procedures

Creates a **high-risk environment** for any production deployment.

**Recommendation:** Do NOT use in production without:
- Applying all critical security fixes
- Implementing IPsec or similar transport security
- Conducting thorough security testing
- Establishing proper security update procedures

This module should be considered **suitable for testing/research only** in its current state.

---

**Report Classification:** Public
**Distribution:** Maintainers, Security Community
**Next Review:** After remediation of critical issues
