# 🛡️ Threat Hunting Report: Crypto Mining Activity Detection (Cryptojacking)

## 🎯 Executive Summary

This report documents a successful threat hunting exercise using **Brim Security** and **Suricata NIDS** to investigate a network packet capture (PCAP) for evidence of illicit cryptocurrency mining (cryptojacking). The investigation confirmed that a single internal host was exploiting corporate resources to connect to a known mining pool, resulting in massive data transfer volumes and triggering high-severity alerts.

---

## 🔎 Investigation Workflow and Analysis Steps

The investigation followed a structured approach using Zeek Query Language (ZQL) in Brim to move from broad traffic analysis to specific security context.

### 1. Identifying Highly Communicative Hosts

The initial step was to analyze connection logs (`conn`) to identify the most active source hosts, indicating unusual or suspicious activity.

**Query:**
```zql
cut id.orig_h, id.resp_p, id.resp_h | sort | uniq -c | sort -r

Finding:
An internal IP address, 192.168.1.100, was identified as the overwhelming source of network connections, marking it as the Suspect Host.

2. Analyzing Port Usage and Service Anomalies
Connection records were examined for non-standard port usage, which often signals malicious or unauthorized activity attempting to bypass filtering.

Query:

Code snippet

_path=="conn" | cut id.resp_p, service | sort | uniq -c | sort -r count
Finding:
The traffic involved multiple non-standard, high ports (e.g., 19999, 8888, 6666) with the service field often reported as unknown, a pattern highly consistent with mining pool communications.

3. Quantifying Resource Exploitation (Data Volume)
To confirm the exploitation of network resources, total bytes transferred for each connection were calculated and sorted.

Query:

Code snippet

_path=="conn" | put total_bytes := orig_bytes + resp_bytes | sort -r total_bytes | cut uid, id, orig_bytes, resp_bytes, total_bytes
Finding:
The connections originating from 192.168.1.100 accounted for the highest volumes of data transfer, providing strong evidence of continuous resource usage characteristic of a mining client.

4. Suricata Alert Validation
Suricata alerts were checked for high-fidelity security indicators to quickly validate the suspicion.

Query:

Code snippet

event_type=="alert" | count() by alert.severity,alert.category | sort count
Finding:
Suricata alerts provided direct confirmation, categorizing the activity as Crypto Currency Mining.

5. Isolating and Identifying the Mining Pool Server
The focus was narrowed to the suspect host's connections to pinpoint the external destination.

Query:

Code snippet

_path=="conn" | 192.168.1.100
Finding:
The primary external destination, identified as the mining pool server, was 101.201.172.235 communicating over port 8888 and others.

6. Mapping to MITRE ATT&CK Framework
The final step was to map the detected security event to the MITRE ATT&CK framework for standardized reporting and mitigation planning.

Query:

Code snippet

event_type=="alert" | cut alert.category, alert.metadata.mitre_technique_name, alert.metadata.mitre_technique_id, alert.metadata.mitre_tactic_name | sort | uniq -c
Finding:
The activity maps to the following Tactic and Technique: Impact (TA0040): Resource Hijacking (T1496).

📝 Final Answers and Metrics
The following metrics were derived directly from the analysis of the PCAP file in Brim:

Question 1: What is the amount of transferred total bytes to "101.201.172.235:8888"?
This was calculated by summing the orig_bytes and resp_bytes for all filtered connections.

Query:

Code snippet

_path=="conn" | id.resp_h==101.201.172.235 and id.resp_p==8888 | sum(orig_bytes + resp_bytes)
Correct Answer:
| Metric | Value (Bytes) |
| :--- | :--- |
| Total Transferred Bytes | 233,755 |

Question 2: What is the detected MITRE tactic id?
This was extracted from the Suricata alert metadata.

Query:

Code snippet

event_type=="alert" | cut alert.metadata.mitre_tactic_id | uniq
Correct Answer:
| Metric | ID |
| :--- | :--- |
| MITRE Tactic ID | TA0040 |

