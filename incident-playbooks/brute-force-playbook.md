# Incident Response Playbook: Brute Force Attack Detection

**Version:** 1.0  
**Date Created:** June 2026  
**Last Updated:** June 2026  
**Author:** SOC Detection Engineering Team  
**Status:** Active

---

## 1. Executive Summary

This playbook provides step-by-step procedures for SOC analysts to investigate and respond to **brute force login attacks** detected by SIEM monitoring. Brute force attacks are a common initial access vector used by attackers to compromise systems and establish a foothold in the network.

**Key Metrics:**
- **Detection Rule:** Event 4625 (Failed Logon)
- **Severity:** Medium (can escalate to High if widespread)
- **Response Time SLA:** 30 minutes
- **MITRE ATT&CK:** T1110.001 (Credential Stuffing), T1110.003 (Password Spraying)

---

## 2. Detection Trigger

### What Triggers This Playbook

**Primary Indicator:**
Multiple failed login attempts (Event 4625) from the same source IP targeting the same user account within a short time window.

**Kibana Query (Alert Condition):**
```
event.code: 4625 
AND winlog.event_data.IpAddress: * 
AND winlog.event_data.TargetUserName: *
```

**Threshold for Alert:**
- **5 or more failed logons**
- **From same source IP**
- **To same target account**
- **Within 10 minutes**

### Example Alert Message
```
ALERT: Brute Force Attack Detected
Severity: MEDIUM
Source IP: 203.0.113.45
Target Account: sarah.johnson
Failed Attempts: 7
Time Window: 10 minutes
Last Attempt: 2026-06-20 14:35:22 UTC
```

---

## 3. Incident Classification

### Severity Levels

| Level | Criteria | Response Time |
|-------|----------|----------------|
| **LOW** | 3-4 failed attempts, single account, isolated event | 1 hour |
| **MEDIUM** | 5-10 failed attempts, single account, concentrated timeframe | 30 minutes |
| **HIGH** | 10+ failed attempts, multiple accounts, multiple source IPs | 15 minutes |
| **CRITICAL** | Successful logon after failed attempts + lateral movement | Immediate |

### MITRE ATT&CK Mapping

- **Tactic:** Initial Access, Credential Access
- **Technique:** T1110 (Brute Force)
  - T1110.001: Credential Stuffing
  - T1110.003: Password Spraying
- **Sub-technique Details:**
  - **Credential Stuffing:** Attacker uses known compromised usernames/passwords from previous breaches
  - **Password Spraying:** Attacker tries common passwords against many accounts to avoid lockout

---

## 4. Investigation Procedure

### Phase 1: Alert Validation (5 minutes)

**Step 1.1: Confirm Alert is Legitimate**

Go to Kibana Discover and run:

```
event.code: 4625 
AND winlog.event_data.IpAddress: "203.0.113.45"
AND winlog.event_data.TargetUserName: "sarah.johnson"
AND @timestamp >= now-30m
```

**What to look for:**
- ✅ Multiple 4625 events (failed logins)
- ✅ All from same source IP
- ✅ All targeting same user
- ✅ Events concentrated in 10-30 min window

**If NOT confirmed:** Alert might be false positive. Check for:
- User repeatedly entering wrong password (legitimate)
- Application misconfiguration retrying auth
- Cached credentials issue

---

### Phase 2: Scope Assessment (10 minutes)

**Step 2.1: Determine Attack Scope**

**Question 1: Single User or Multiple?**

```
event.code: 4625 
AND winlog.event_data.IpAddress: "203.0.113.45"
AND @timestamp >= now-30m
| stats count as FailedAttempts by winlog.event_data.TargetUserName
```

- **If 1 user:** Targeted attack (account is valuable target)
- **If 2-5 users:** Credential stuffing (attacker has compromised list)
- **If 6+ users:** Password spraying (random guessing)

**Question 2: Single Source or Multiple?**

```
event.code: 4625 
AND winlog.event_data.TargetUserName: "sarah.johnson"
AND @timestamp >= now-30m
| stats count as FailedAttempts by winlog.event_data.IpAddress
```

- **If 1 IP:** Single attacker/bot
- **If 2-5 IPs:** Distributed attack (botnet)
- **If 6+ IPs:** Large-scale attack (consider blocking entire subnet)

**Document Findings:**
```
SCOPE SUMMARY:
- Target Account(s): sarah.johnson
- Source IP(s): 203.0.113.45
- Failed Attempts: 7
- Time Window: 10 minutes
- Attack Type: Targeted (single user) / Distributed (credential stuffing)
- Geographic Source: [IP geolocation if available]
```

---

### Phase 3: Failure Reason Analysis (5 minutes)

**Step 3.1: Why Did Logins Fail?**

```
event.code: 4625 
AND winlog.event_data.IpAddress: "203.0.113.45"
AND winlog.event_data.TargetUserName: "sarah.johnson"
AND @timestamp >= now-30m
| stats count by winlog.event_data.FailureReason
```

**Common Failure Reasons:**

| Reason | Interpretation | Severity |
|--------|-----------------|----------|
| "Unknown user name or bad password." | Attacker trying wrong passwords | Medium |
| "Account locked out." | System blocked after threshold | Medium |
| "Account disabled." | Admin disabled account | Low |
| "User must change password at next logon." | User expired password | Low |

**Note:** If failure reason is "Account locked out," the account protection **worked** — account is locked to prevent further attempts. Still investigate but severity is lower.

---

### Phase 4: Account Context (5 minutes)

**Step 4.1: Understand the Target Account**

**Questions to Answer:**

1. **What does this account do?**
   - Is it a high-value account? (CEO, sysadmin, service account)
   - Or low-value? (temp contractor, inactive account)

2. **Has this account been accessed before by this IP?**
   ```
   event.code: 4624 
   AND winlog.event_data.TargetUserName: "sarah.johnson"
   AND winlog.event_data.IpAddress: "203.0.113.45"
   ```
   - If YES: Legitimate user accessing from that location (lower risk)
   - If NO: First time = suspicious

3. **When did the user last successfully log in?**
   ```
   event.code: 4624 
   AND winlog.event_data.TargetUserName: "sarah.johnson"
   | sort @timestamp desc
   | limit 1
   ```
   - Compare timestamp with attack time
   - If user is currently active, they should be aware of attack

**Document:**
```
ACCOUNT CONTEXT:
- User: sarah.johnson (Senior Financial Analyst)
- Account Type: Interactive user (not service account)
- Last Successful Login: 2026-06-20 08:15 (from IP 192.168.1.100 - office)
- High-Value Account: YES (financial access)
- Prior Access from Attack IP: NO
- Account Status: Active/Enabled
```

---

### Phase 5: Source IP Investigation (5 minutes)

**Step 5.1: Investigate Attack Source**

**Questions to Answer:**

1. **Is this IP in our network or external?**
   - 192.168.x.x / 10.x.x.x / 172.16.x.x = Internal (insider threat)
   - Anything else = External (internet attacker)

2. **What country/organization owns this IP?**
   - Use IP geolocation tool (MaxMind, AbuseIPDB, etc.)
   - Check if known botnet/datacenter

3. **Has this IP attacked us before?**
   ```
   event.code: 4625 
   AND winlog.event_data.IpAddress: "203.0.113.45"
   AND @timestamp >= now-90d
   | stats count as TotalFailedAttempts
   ```
   - One-time event or pattern of behavior?

4. **Is this IP in our threat intelligence feeds?**
   - Check if IP is on blocklist (OSINT, VirusTotal, AbuseIPDB)

**Document:**
```
IP INVESTIGATION:
- IP Address: 203.0.113.45
- Location: Moscow, Russia
- Organization: CloudVPN Provider (suspicious)
- Prior Attacks: 23 incidents in last 90 days
- Threat Intel Status: Flagged in AbuseIPDB (2,347 reports)
- Recommendation: BLOCK this IP
```

---

## 5. Containment Actions

### Immediate Actions (Within 30 minutes)

**Action 1: Reset Target Account Password**
- Contact user or reset via admin panel
- Force password change at next logon
- Reason: Attacker may have obtained password

**Action 2: Review Recent Successful Logins**
```
event.code: 4624 
AND winlog.event_data.TargetUserName: "sarah.johnson"
AND @timestamp >= now-7d
```
- Check if attacker successfully logged in at any point
- If YES: Escalate to critical incident response

**Action 3: Block Source IP (if external)**
- Add IP to firewall blocklist
- Block at VPN/perimeter
- Do NOT do this if IP is internal (investigate insider threat instead)

**Action 4: Enable Account Lockout Notification**
- Alert user of breach attempt
- Tell them to change password on personal devices
- Watch for credential reuse elsewhere

### Escalation Decision

**Escalate to Critical Incident Response if:**
- ✅ Successful logon found (Event 4624) after failed attempts
- ✅ Attacker accessed sensitive systems/data
- ✅ Multiple high-value accounts targeted
- ✅ Evidence of lateral movement
- ✅ Internal IP (insider threat)

**If Escalated:**
1. Isolate affected systems from network
2. Preserve forensic evidence (logs, memory, disk)
3. Notify incident response team
4. Engage security leadership

---

## 6. Eradication & Recovery

### If Successful Logon Detected

**Forensic Steps:**

1. **Determine Attacker Dwell Time**
   - When did they first get in?
   - How long were they in system?
   - Timeline is critical

2. **Identify Data Accessed**
   ```
   Check event logs for:
   - File access logs (Event 4663, 4656)
   - Network connections (Sysmon Event 3)
   - Process execution (Sysmon Event 1)
   - Registry modifications (Event 4657)
   ```

3. **Check for Persistence Mechanisms**
   ```
   Look for:
   - New scheduled tasks (Event 4698)
   - New services (Event 4697)
   - New user accounts (Event 4720)
   - Remote access tools installed
   ```

4. **Remediation Actions**
   - Change all passwords (especially service accounts)
   - Remove persistence mechanisms
   - Patch exploited vulnerabilities
   - Rebuild compromised systems if necessary

---

## 7. Detection Rule Tuning

### False Positive Scenarios

**Scenario 1: User Locked Out After Password Expiration**
- User tries to log in, password expired, system locks account
- Results in multiple failed attempts
- **Not an attack** — system working as designed

**Tuning:** Filter out accounts with recent password changes
```
event.code: 4625 
AND winlog.event_data.FailureReason: "Account locked out"
AND NOT (event.code: 4723) [Password Changed in last 24h]
```

**Scenario 2: Application Retry Logic**
- Service account password is wrong in config
- Application retries every 30 seconds
- Results in dozens of failed attempts over hours

**Tuning:** Threshold should be "5+ in 10 minutes" (not "5+ ever")

**Scenario 3: VPN Clients Testing Connection**
- Corporate VPN client tests login with cached credentials
- On fresh install, this can generate many failures quickly

**Tuning:** Exclude known VPN IP ranges

### Tuning Parameters

Adjust thresholds based on environment:

**Conservative (more alerts, more false positives):**
- Threshold: 3+ failed attempts in 5 minutes

**Moderate (balanced):**
- Threshold: 5+ failed attempts in 10 minutes ← **RECOMMENDED**

**Aggressive (fewer alerts, may miss attacks):**
- Threshold: 10+ failed attempts in 15 minutes

---

## 8. Documentation & Reporting

### Incident Log Entry

```
INCIDENT REPORT: Brute Force Attack

Date/Time Detected: 2026-06-20 14:35:22 UTC
Detection Rule: Event 4625 (Failed Logon)
Severity: MEDIUM
Status: RESOLVED

SUMMARY:
Detected brute force attack against user sarah.johnson from IP 203.0.113.45.
7 failed login attempts within 10 minutes. Account protection activated, 
attacker locked out. No successful access identified.

INVESTIGATION SUMMARY:
- Target: sarah.johnson (Senior Financial Analyst) - High-value account
- Source: 203.0.113.45 (Moscow, Russia - CloudVPN)
- Failure Reason: Unknown user or bad password
- Threat Intel: IP flagged in AbuseIPDB (2,347 reports)
- Prior Attacks: 23 incidents in last 90 days from this IP

ACTIONS TAKEN:
1. ✅ Confirmed attack via Kibana logs
2. ✅ Assessed scope (single account, single source)
3. ✅ Contacted user - no legitimate access attempts
4. ✅ Reset account password + forced password change
5. ✅ Added IP to firewall blocklist
6. ✅ Reviewed user login history - no suspicious access
7. ✅ Closed incident - no escalation needed

LESSONS LEARNED:
- Firewall rule added to block CloudVPN IP range
- Recommend MFA for all high-value accounts (sarah.johnson included)
- Consider password spraying detection rule for multiple accounts

TIME TO DETECT: 2 minutes (real-time alert)
TIME TO INVESTIGATE: 20 minutes
TIME TO REMEDIATE: 30 minutes
TOTAL INCIDENT TIME: 52 minutes
```

---

## 9. Metrics & KPIs

Track these metrics over time:

- **Detection Accuracy:** % of alerts that are true positives (goal: >90%)
- **Time to Detect:** How fast do we catch attacks? (goal: <5 min)
- **Time to Respond:** How fast do we take action? (goal: <30 min)
- **Attack Frequency:** Count of brute force attempts per week
- **Attack Sources:** Top 10 most frequent attacker IPs
- **Target Accounts:** Most attacked accounts (likely high-value targets)

**Sample Kibana Dashboard Query:**
```
event.code: 4625 
| stats count as FailedAttempts by winlog.event_data.IpAddress
| sort FailedAttempts desc
| limit 10
```

---

## 10. Appendix: Reference Information

### Event 4625 Fields Reference

| Field | Meaning | Example |
|-------|---------|---------|
| `winlog.event_data.IpAddress` | Source IP of login attempt | 203.0.113.45 |
| `winlog.event_data.IpPort` | Source port | 12345 |
| `winlog.event_data.TargetUserName` | Account being attacked | sarah.johnson |
| `winlog.event_data.TargetDomainName` | Domain of account | COMPANY |
| `winlog.event_data.LogonType` | Type of logon (2=interactive, 3=network, etc.) | 3 |
| `winlog.event_data.FailureReason` | Why logon failed | Unknown user or bad password |
| `winlog.event_data.Status` | Error code | 0xc000006d |
| `winlog.event_data.SubjectUserName` | Account attempting logon (often SYSTEM) | SYSTEM |

### Logon Types

- **Type 2:** Interactive logon (keyboard/mouse)
- **Type 3:** Network logon (remote access, RDP)
- **Type 4:** Batch logon (scheduled task)
- **Type 5:** Service logon (service account)
- **Type 7:** Unlock logon (screensaver)
- **Type 10:** Remote interactive (RDP)

### Related Events to Review

When investigating brute force, also check:

| Event | Description | Kibana Query |
|-------|-------------|--------------|
| 4624 | Successful logon | `event.code: 4624 AND winlog.event_data.TargetUserName: "sarah.johnson"` |
| 4740 | Account locked out | `event.code: 4740 AND winlog.event_data.TargetUserName: "sarah.johnson"` |
| 4672 | Special privileges assigned | Check for privilege escalation |
| 4648 | Logon with explicit creds | Check for lateral movement |

---

## 11. Revision History

| Version | Date | Changes | Author |
|---------|------|---------|--------|
| 1.0 | 2026-06-20 | Initial version | SOC Team |

---

## Approval & Sign-Off

**Created By:** SOC Detection Engineering  
**Reviewed By:** [SOC Manager]  
**Approved By:** [Security Leadership]  
**Last Review Date:** 2026-06-20  
**Next Review Date:** 2026-09-20 (Quarterly)

