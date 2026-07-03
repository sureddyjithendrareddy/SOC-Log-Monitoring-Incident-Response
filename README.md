# SOC Log Monitoring & Incident Response using Splunk

![Platform](https://img.shields.io/badge/Platform-Linux-green)
![SIEM](https://img.shields.io/badge/SIEM-Splunk-orange)
![Status](https://img.shields.io/badge/Status-Completed-success)
![License](https://img.shields.io/badge/License-MIT-blue)

## Overview

This project demonstrates how a Security Operations Center (SOC) detects
and investigates security incidents using Linux authentication logs and
Splunk SIEM.

The primary objective is to monitor SSH authentication events, identify
brute-force attacks, correlate failed and successful logins, and
visualize security events through interactive dashboards.

------------------------------------------------------------------------

## Objectives

-   Install and configure Splunk Enterprise
-   Monitor Linux authentication logs
-   Detect SSH brute-force attacks
-   Investigate suspicious login attempts
-   Correlate authentication events
-   Build SOC dashboards
-   Perform incident analysis

------------------------------------------------------------------------

## Technologies Used

-   Splunk Enterprise
-   Ubuntu Linux
-   Linux Authentication Logs
-   SSH
-   SPL (Splunk Processing Language)

------------------------------------------------------------------------

## Project Architecture

``` text
Linux Authentication Logs
        │
        ▼
 Splunk Log Collection
        │
        ▼
   Security Index
        │
        ▼
 SPL Queries
        │
        ▼
 Threat Detection
        │
        ▼
 Dashboards & Investigation
```

------------------------------------------------------------------------

## Features

-   Authentication Log Monitoring
-   SSH Brute Force Detection
-   Failed Login Analysis
-   Successful Login Correlation
-   Source IP Identification
-   Target User Identification
-   Splunk Dashboards
-   Incident Investigation

------------------------------------------------------------------------

## Detection Queries

### Detect Failed Logins

``` spl
index=security "Failed password"
```

### Identify Attacking IP Addresses

``` spl
index=security "Failed password"
| rex "from (?<src_ip>\d+\.\d+\.\d+\.\d+)"
| stats count as failed_attempts by src_ip
| sort -failed_attempts
```

### Identify Targeted Users

``` spl
index=security "Failed password"
| rex "user (?<user>\S+)"
| stats count as attempts by user
| sort -attempts
```

### Failed vs Successful Logins

``` spl
index=security ("Failed password" OR "Accepted password")
| rex "from (?<src_ip>\d+\.\d+\.\d+\.\d+)"
| eval auth_result=if(searchmatch("Accepted password"),"Success","Failure")
| stats count by src_ip, auth_result
```

### High-Risk Correlation

``` spl
index=security
| rex "from (?<src_ip>\d+\.\d+\.\d+\.\d+)"
| stats
count(eval(searchmatch("Failed password"))) as failures
count(eval(searchmatch("Accepted password"))) as successes
by src_ip
| where failures > 5 AND successes > 0
```

------------------------------------------------------------------------

## Dashboard Panels

-   Authentication Failures
-   Top Attacking IP Addresses
-   Failed vs Successful Logins
-   High-Risk IP Correlation

------------------------------------------------------------------------

## Project Workflow

1.  Install Splunk Enterprise
2.  Configure Linux log monitoring
3.  Ingest authentication logs
4.  Search using SPL
5.  Detect brute-force attacks
6.  Correlate security events
7.  Investigate suspicious activity
8.  Visualize results using dashboards

------------------------------------------------------------------------

## Security Use Cases

-   SSH Brute Force Detection
-   Credential Abuse Detection
-   Account Compromise Investigation
-   Authentication Monitoring
-   Incident Response
-   Threat Hunting

------------------------------------------------------------------------

## Learning Outcomes

-   Splunk Installation & Configuration
-   Log Collection & Indexing
-   SPL Query Writing
-   Authentication Event Analysis
-   Threat Detection
-   Event Correlation
-   Dashboard Development
-   SOC Investigation Workflow

------------------------------------------------------------------------

## Repository Structure

``` text
.
├── README.md
├── Suricata_Installation_Config.txt
├── Suricata_IDPS_SETUP_Attacks_Demo.txt
├── local.rules.txt
└── NOT_DEMO_OTHER_RULES.txt
```

------------------------------------------------------------------------

## Future Improvements

-   Real-time Alerting
-   Email Notifications
-   Threat Intelligence Integration
-   MITRE ATT&CK Mapping
-   Automated Incident Response
-   SOAR Integration

------------------------------------------------------------------------

## Author

**Jithendra Reddy**

Cybersecurity Student \| SOC Analyst \| Blue Team Enthusiast

-   GitHub: https://github.com/sureddyjithendrareddy
-   LinkedIn: https://linkedin.com/in/sureddyjithendrareddy

------------------------------------------------------------------------

⭐ If you found this project helpful, consider giving it a star.
